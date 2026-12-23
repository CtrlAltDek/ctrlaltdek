package store

import (
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"

	"github.com/ctrlaltdek/ctrlaltdek/internal/audit"
)

const policyAudit = "policy-audit"

var errConflict = errors.New("store: stale policy or audit state")

// The directory lock excludes other processes; mu serialises the two append
// paths within this process. Each entry has exactly one home. Never write to
// runtime.db from a policy transaction (separate WALs are not atomic).
func (s *Store) nextAudit(policy interface {
	QueryRow(string, ...any) *sql.Row
}, rec any) (int64, error) {
	var n, lastRuntime, m int64
	if err := s.runtime.QueryRow(`SELECT COUNT(*),COALESCE(MAX(seq),0) FROM audit`).Scan(&n, &lastRuntime); err != nil {
		return 0, err
	}
	if err := policy.QueryRow(`SELECT COUNT(*) FROM records WHERE kind=?`, policyAudit).Scan(&m); err != nil {
		return 0, err
	}
	seq := n + m + 1
	r, ok := rec.(audit.Record)
	if !ok || r.Seq != seq || lastRuntime >= seq {
		return 0, errConflict
	}
	if seq == 1 {
		if r.PrevHash != "" {
			return 0, errConflict
		}
		return seq, nil
	}
	var previous audit.Record
	var blob []byte
	id := strconv.FormatInt(seq-1, 10)
	if lastRuntime == seq-1 {
		if err := s.runtime.QueryRow(`SELECT blob FROM audit WHERE seq=?`, seq-1).Scan(&blob); err != nil {
			return 0, err
		}
		if err := s.open(partAudit, blob, &previous, "audit", id, "1"); err != nil {
			return 0, err
		}
	} else {
		key := s.keys[partPolicy].Blind(policyAudit, id)
		if err := policy.QueryRow(`SELECT blob FROM records WHERE kind=? AND key=?`, policyAudit, key).Scan(&blob); err != nil {
			return 0, err
		}
		if err := s.open(partPolicy, blob, &previous, "records", policyAudit, key, "1"); err != nil {
			return 0, err
		}
	}
	if previous.Seq != seq-1 || previous.Hash != r.PrevHash {
		return 0, errConflict
	}
	return seq, nil
}

// LoadAudit merges the existing history and policy entries without copying or
// migrating either. audit.Open verifies the resulting contiguous hash chain.
func (s *Store) LoadAudit() ([]json.RawMessage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.policyFault != nil {
		return nil, s.policyFault
	}
	history, err := s.loadRuntimeAudit()
	if err != nil {
		return nil, err
	}
	entries, err := s.loadPolicy(policyAudit)
	if err != nil {
		return nil, err
	}
	ordered := make([]json.RawMessage, len(history)+len(entries))
	for _, raw := range append(history, entries...) {
		var header struct {
			Seq int64 `json:"seq"`
		}
		if err := json.Unmarshal(raw, &header); err != nil {
			return nil, err
		}
		if header.Seq < 1 || header.Seq > int64(len(ordered)) || ordered[header.Seq-1] != nil {
			return nil, errConflict
		}
		ordered[header.Seq-1] = raw
	}
	return ordered, nil
}

func requireOne(result sql.Result, err error) error {
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return errConflict
	}
	return nil
}

// CommitPolicy is the only policy write path. Policy records keep their
// existing key and AEAD layout; claims and audit slots are insert-only.
func (s *Store) CommitPolicy(r audit.Record, changes []audit.Change) (err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.policyFault != nil {
		return s.policyFault
	}
	tx, err := s.policy.Begin()
	if err != nil {
		return err
	}
	defer func() {
		if rollback := tx.Rollback(); rollback != nil && !errors.Is(rollback, sql.ErrTxDone) {
			err = errors.Join(err, audit.ErrUncertain, rollback)
		}
		// A failed COMMIT may leave SQLite in a transaction even though
		// database/sql considers the Tx done. Do not read it as durable.
		if errors.Is(err, audit.ErrUncertain) {
			s.policyFault = err
		}
	}()
	seq, err := s.nextAudit(tx, r)
	if err != nil {
		return err
	}
	for _, c := range changes {
		if !slices.Contains([]string{"action", "grant", "connection-mode", "dispatch-claim", "processor-grant", "view-claim", "trial-budget", "copilot-binding", "http-source", "http-source-removed"}, c.Kind) || c.ID == "" {
			return errors.New("store: invalid policy slot")
		}
		key := s.keys[partPolicy].Blind(c.Kind, c.ID)
		if c.After == nil {
			if c.Kind != "connection-mode" && c.Kind != "processor-grant" && c.Kind != "view-claim" && c.Kind != "trial-budget" {
				return errConflict
			}
			if err := s.checkVersion(tx, c.Kind, key, c.Before); err != nil {
				return err
			}
			continue
		}
		blob, err := s.seal(partPolicy, c.After, "records", c.Kind, key, "1")
		if err != nil {
			return err
		}
		if c.Before == ([sha256.Size]byte{}) {
			if err := requireOne(tx.Exec(`INSERT INTO records(kind,key,blob) VALUES(?,?,?)`, c.Kind, key, blob)); err != nil {
				return err
			}
			continue
		}
		if c.Kind == "dispatch-claim" || c.Kind == "view-claim" || c.Kind == "copilot-binding" || c.Kind == "http-source" || c.Kind == "http-source-removed" {
			return errConflict
		}
		if err := s.checkVersion(tx, c.Kind, key, c.Before); err != nil {
			return err
		}
		if err := requireOne(tx.Exec(`UPDATE records SET blob=? WHERE kind=? AND key=?`, blob, c.Kind, key)); err != nil {
			return err
		}
	}
	key := s.keys[partPolicy].Blind(policyAudit, strconv.FormatInt(seq, 10))
	blob, err := s.seal(partPolicy, r, "records", policyAudit, key, "1")
	if err != nil {
		return err
	}
	if err := requireOne(tx.Exec(`INSERT INTO records(kind,key,blob) VALUES(?,?,?)`, policyAudit, key, blob)); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("%w: %w", audit.ErrUncertain, err)
	}
	return nil
}

func (s *Store) checkVersion(tx *sql.Tx, kind, key string, expected [sha256.Size]byte) error {
	var blob []byte
	err := tx.QueryRow(`SELECT blob FROM records WHERE kind=? AND key=?`, kind, key).Scan(&blob)
	if errors.Is(err, sql.ErrNoRows) && expected == ([sha256.Size]byte{}) {
		return nil
	}
	if err != nil {
		return err
	}
	var raw json.RawMessage
	if err := s.open(partPolicy, blob, &raw, "records", kind, key, "1"); err != nil {
		return err
	}
	if sha256.Sum256(raw) != expected {
		return errConflict
	}
	return nil
}
