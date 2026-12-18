// Package audit is an append-only, hash-chained, redacted action history.
package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sync"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/hooks"
)

// Record is one audit entry. Payload text is never stored; only its digest and length.
type Record struct {
	Seq               int64     `json:"seq"`
	At                time.Time `json:"at"`
	Kind              string    `json:"kind"`
	Actor             string    `json:"actor"`
	ActionID          string    `json:"actionId,omitempty"`
	GrantID           string    `json:"grantId,omitempty"`
	Operation         string    `json:"operation,omitempty"`
	ConnectionID      string    `json:"connectionId,omitempty"`
	Account           string    `json:"account,omitempty"`
	Destination       string    `json:"destination,omitempty"`
	TargetRevision    string    `json:"targetRevision,omitempty"`
	PayloadDigest     string    `json:"payloadDigest,omitempty"`
	PayloadLength     int       `json:"payloadLength,omitempty"`
	Decision          string    `json:"decision,omitempty"`
	Outcome           string    `json:"outcome,omitempty"`
	ProviderRequestID string    `json:"providerRequestId,omitempty"`
	PolicyVersion     int       `json:"policyVersion,omitempty"`
	Reasons           []string  `json:"reasons,omitempty"`
	Simulated         bool      `json:"simulated"`
	PrevHash          string    `json:"prevHash"`
	Hash              string    `json:"hash"`
}

// Persister stores records.
type Persister interface {
	AppendAudit(rec any) (int64, error)
	LoadAudit() ([]json.RawMessage, error)
}

// Log is the audit log.
type Log struct {
	mu      sync.Mutex
	p       Persister
	last    string
	records []Record
	onAdd   func(Record)
}

// Open loads and verifies the existing chain.
func Open(p Persister) (*Log, error) {
	l := &Log{p: p}
	raws, err := p.LoadAudit()
	if err != nil {
		return nil, err
	}
	for _, raw := range raws {
		var r Record
		if err := json.Unmarshal(raw, &r); err != nil {
			return nil, err
		}
		l.records = append(l.records, r)
	}
	if err := l.verifyLocked(); err != nil {
		return nil, err
	}
	if n := len(l.records); n > 0 {
		l.last = l.records[n-1].Hash
	}
	return l, nil
}

// OnAppend registers a listener.
func (l *Log) OnAppend(fn func(Record)) { l.onAdd = fn }

func hashOf(r Record) string {
	r.Hash = ""
	b, _ := json.Marshal(r)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// Append redacts, chains and persists a record.
func (l *Log) Append(r Record) (Record, error) {
	l.mu.Lock()
	r.At = time.Now().UTC()
	r.Seq = int64(len(l.records)) + 1
	for i, s := range r.Reasons {
		r.Reasons[i] = hooks.Redact(s)
	}
	r.Destination = hooks.Redact(r.Destination)
	r.PrevHash = l.last
	r.Hash = hashOf(r)
	if _, err := l.p.AppendAudit(r); err != nil {
		l.mu.Unlock()
		return r, err
	}
	l.records = append(l.records, r)
	l.last = r.Hash
	fn := l.onAdd
	l.mu.Unlock()
	if fn != nil {
		fn(r)
	}
	return r, nil
}

// List returns up to n records, newest first.
func (l *Log) List(n int) []Record {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []Record
	for i := len(l.records) - 1; i >= 0 && len(out) < n; i-- {
		out = append(out, l.records[i])
	}
	return out
}

// Verify recomputes the hash chain.
func (l *Log) Verify() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.verifyLocked()
}

func (l *Log) verifyLocked() error {
	prev := ""
	for _, r := range l.records {
		if r.PrevHash != prev || hashOf(r) != r.Hash {
			return errors.New("audit: hash chain verification failed")
		}
		prev = r.Hash
	}
	return nil
}

// MemoryPersister is used in tests.
type MemoryPersister struct {
	mu   sync.Mutex
	Recs []json.RawMessage
}

// AppendAudit implements Persister.
func (m *MemoryPersister) AppendAudit(rec any) (int64, error) {
	b, err := json.Marshal(rec)
	if err != nil {
		return 0, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.Recs = append(m.Recs, b)
	return int64(len(m.Recs)), nil
}

// LoadAudit implements Persister.
func (m *MemoryPersister) LoadAudit() ([]json.RawMessage, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]json.RawMessage(nil), m.Recs...), nil
}
