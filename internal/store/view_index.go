package store

import (
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"strconv"

	"github.com/ctrlaltdek/ctrlaltdek/internal/audit"
	"github.com/ctrlaltdek/ctrlaltdek/internal/view"
)

type viewKey struct{ workspace, id string }
type viewHead struct {
	revision, sequence int64
	digest             [sha256.Size]byte
}

type rowQuerier interface{ QueryRow(string, ...any) *sql.Row }

func dataVersion(db rowQuerier) (int64, error) {
	var version int64
	err := db.QueryRow(`PRAGMA data_version`).Scan(&version)
	return version, err
}

// The authenticated cache is per store, shared by every view service. Existing
// encrypted history and AAD stay unchanged; reopening rebuilds the cache once.
func (s *Store) loadIndexedViewHistoryLocked() ([]view.Revision, error) {
	if s.viewFault != nil {
		return nil, s.viewFault
	}
	version, err := dataVersion(s.runtime)
	if err != nil {
		return nil, err
	}
	rows, err := s.runtime.Query(`SELECT seq, blob FROM view_revisions ORDER BY seq`)
	if err != nil {
		return nil, err
	}
	heads := make(map[viewKey]viewHead)
	var sequence int64
	var revisions []view.Revision
	readErr := func() error {
		defer rows.Close()
		for rows.Next() {
			var seq int64
			var blob []byte
			if err := rows.Scan(&seq, &blob); err != nil {
				return err
			}
			var r view.Revision
			if err := s.open(partViews, blob, &r, "view_revisions", strconv.FormatInt(seq, 10), "1"); err != nil {
				return fmt.Errorf("view revision %d: %w", seq, err)
			}
			key := viewKey{r.Workspace, r.ViewID}
			if seq != sequence+1 || r.Workspace == "" || r.ViewID == "" || r.Revision != heads[key].revision+1 {
				return errConflict
			}
			heads[key] = viewHead{r.Revision, seq, sha256.Sum256(blob)}
			sequence = seq
			revisions = append(revisions, r)
		}
		return rows.Err()
	}()
	if readErr != nil {
		return nil, readErr
	}
	current, err := dataVersion(s.runtime)
	if err != nil {
		return nil, err
	}
	if version != current {
		return nil, s.faultViewIndex(errConflict)
	}
	if s.viewHeads != nil {
		if sequence != s.viewSequence || version != s.viewDataVersion || len(heads) != len(s.viewHeads) {
			return nil, s.faultViewIndex(errConflict)
		}
		for key, head := range heads {
			if s.viewHeads[key] != head {
				return nil, s.faultViewIndex(errConflict)
			}
		}
	} else {
		s.viewHeads, s.viewSequence, s.viewDataVersion = heads, sequence, version
	}
	return revisions, nil
}

func (s *Store) faultViewIndex(err error) error {
	s.viewFault = errors.Join(audit.ErrUncertain, err)
	return s.viewFault
}

func (s *Store) appendIndexedViewRevisionLocked(r view.Revision) (err error) {
	if s.viewFault != nil {
		return s.viewFault
	}
	if s.viewHeads == nil {
		if _, err := s.loadIndexedViewHistoryLocked(); err != nil {
			return err
		}
	}
	key := viewKey{r.Workspace, r.ViewID}
	head := s.viewHeads[key]
	if r.Revision != head.revision+1 {
		return &view.ConflictError{Current: head.revision}
	}
	tx, err := s.runtime.Begin()
	if err != nil {
		return err
	}
	defer func() {
		if rollback := tx.Rollback(); rollback != nil && !errors.Is(rollback, sql.ErrTxDone) {
			err = s.faultViewIndex(errors.Join(err, rollback))
		}
	}()
	version, err := dataVersion(tx)
	if err != nil {
		return err
	}
	var sequence int64
	if err := tx.QueryRow(`SELECT COALESCE(MAX(seq),0) FROM view_revisions`).Scan(&sequence); err != nil {
		return err
	}
	if version != s.viewDataVersion || sequence != s.viewSequence {
		return s.faultViewIndex(errConflict)
	}
	if head.sequence != 0 {
		var blob []byte
		if err := tx.QueryRow(`SELECT blob FROM view_revisions WHERE seq=?`, head.sequence).Scan(&blob); err != nil {
			return s.faultViewIndex(err)
		}
		if sha256.Sum256(blob) != head.digest {
			return s.faultViewIndex(errConflict)
		}
	}
	current, err := dataVersion(tx)
	if err != nil {
		return err
	}
	if current != version {
		return s.faultViewIndex(errConflict)
	}
	next := sequence + 1
	blob, err := s.seal(partViews, r, "view_revisions", strconv.FormatInt(next, 10), "1")
	if err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO view_revisions(seq, blob) VALUES(?,?)`, next, blob); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return s.faultViewIndex(err)
	}
	s.viewHeads[key] = viewHead{r.Revision, next, sha256.Sum256(blob)}
	s.viewSequence = next
	return nil
}
