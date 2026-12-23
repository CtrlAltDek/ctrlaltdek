// Package audit is an append-only, hash-chained, redacted action history.
package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"sync"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/hooks"
)

// Record is one audit entry. Payload text is never stored; only its digest and length.
type Record struct {
	Seq                       int64     `json:"seq"`
	At                        time.Time `json:"at"`
	Kind                      string    `json:"kind"`
	Actor                     string    `json:"actor"`
	ActionID                  string    `json:"actionId,omitempty"`
	GrantID                   string    `json:"grantId,omitempty"`
	Operation                 string    `json:"operation,omitempty"`
	ConnectionID              string    `json:"connectionId,omitempty"`
	ConnectionMode            string    `json:"connectionMode,omitempty"`
	Account                   string    `json:"account,omitempty"`
	Destination               string    `json:"destination,omitempty"`
	TargetRevision            string    `json:"targetRevision,omitempty"`
	PayloadDigest             string    `json:"payloadDigest,omitempty"`
	EffectiveDigest           string    `json:"effectiveDigest,omitempty"`
	Registration              string    `json:"registration,omitempty"`
	ProcessorDigest           string    `json:"processorDigest,omitempty"`
	GrantDigest               string    `json:"grantDigest,omitempty"`
	TransferState             string    `json:"transferState,omitempty"`
	TrialState                string    `json:"trialState,omitempty"`
	TrialSubmission           int       `json:"trialSubmission,omitempty"`
	UserRequestedInference    bool      `json:"userRequestedInference,omitempty"`
	Classification            string    `json:"classification,omitempty"`
	DistinctItems             int       `json:"distinctItems,omitempty"`
	DistinctFields            int       `json:"distinctFields,omitempty"`
	GrantUse                  int       `json:"grantUse,omitempty"`
	PayloadLength             int       `json:"payloadLength,omitempty"`
	Decision                  string    `json:"decision,omitempty"`
	Outcome                   string    `json:"outcome,omitempty"`
	ProviderRequestID         string    `json:"providerRequestId,omitempty"`
	AdapterRequestID          string    `json:"adapterRequestId,omitempty"`
	AdapterErrorCode          string    `json:"adapterErrorCode,omitempty"`
	EgressErrorCode           string    `json:"egressErrorCode,omitempty"`
	AdapterOutcomeUnconfirmed bool      `json:"adapterOutcomeUnconfirmed,omitempty"`
	AdapterCredentialSequence uint64    `json:"adapterCredentialSequence,omitempty"`
	CredentialExpiresMS       int64     `json:"credentialExpiresMs,omitempty"`
	AdapterProfileID          string    `json:"adapterProfileId,omitempty"`
	CredentialGeneration      string    `json:"credentialGeneration,omitempty"`
	AdapterDeadlineMS         int64     `json:"adapterDeadlineMs,omitempty"`
	ResolvedModel             string    `json:"resolvedModel,omitempty"`
	DownstreamProcessor       string    `json:"downstreamProcessor,omitempty"`
	ReportedProviderID        string    `json:"reportedProviderId,omitempty"`
	InputTokens               int64     `json:"inputTokens,omitempty"`
	OutputTokens              int64     `json:"outputTokens,omitempty"`
	AdapterEvidenceAdvisory   bool      `json:"adapterEvidenceAdvisory,omitempty"`
	PolicyVersion             int       `json:"policyVersion,omitempty"`
	Reasons                   []string  `json:"reasons,omitempty"`
	Simulated                 bool      `json:"simulated"`
	PrevHash                  string    `json:"prevHash"`
	Hash                      string    `json:"hash"`
}

// Persister stores records.
type Persister interface {
	AppendAudit(rec any) (int64, error)
	LoadAudit() ([]json.RawMessage, error)
}

// Change is a compare-and-set on an encrypted policy slot. A zero Before
// requires an absent slot, including for the immutable dispatch claim. A nil
// After checks a connection mode without writing it.
type Change struct {
	Kind, ID string
	Before   [sha256.Size]byte
	After    json.RawMessage
}

// PolicyStore commits the policy changes and the prepared chain entry in
// one database transaction. There is no sequential-write fallback.
type PolicyStore interface {
	Persister
	LoadPolicy(kind string) ([]json.RawMessage, error)
	CommitPolicy(Record, []Change) error
}

var ErrUncertain = errors.New("commit outcome uncertain; reopen storage to reconcile")

// Log is the audit log.
type Log struct {
	mu      sync.Mutex
	p       Persister
	last    string
	records []Record
	onAdd   func(Record)
	fault   error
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
func (l *Log) OnAppend(fn func(Record)) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.onAdd = fn
}

// Uses requires a shared store instance, not two equal configurations.
func (l *Log) Uses(p PolicyStore) bool {
	v := reflect.ValueOf(p)
	return l != nil && v.Kind() == reflect.Pointer && !v.IsNil() && l.p == p
}

func hashOf(r Record) string {
	r.Hash = ""
	b, _ := json.Marshal(r)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// Append redacts, chains and persists a record.
func (l *Log) Append(r Record) (Record, error) {
	r, notify, err := l.append(r, nil)
	if notify != nil {
		notify()
	}
	return r, err
}

// Commit returns the post-commit notification so the broker can release its
// own lock before invoking listeners. Failed commits never emit an event.
func (l *Log) Commit(r Record, changes []Change) (func(), error) {
	if len(changes) == 0 {
		return nil, errors.New("audit: empty policy change")
	}
	_, notify, err := l.append(r, changes)
	return notify, err
}

func (l *Log) append(r Record, changes []Change) (Record, func(), error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.fault != nil {
		return Record{}, nil, l.fault
	}
	r.At = time.Now().UTC()
	r.Seq = int64(len(l.records)) + 1
	r.Reasons = slices.Clone(r.Reasons)
	for i, s := range r.Reasons {
		r.Reasons[i] = hooks.Redact(s)
	}
	r.Destination = hooks.Redact(r.Destination)
	r.PrevHash = l.last
	r.Hash = hashOf(r)
	var err error
	if changes != nil {
		p, ok := l.p.(PolicyStore)
		if !ok {
			return Record{}, nil, errors.New("audit: transactional policy storage required")
		}
		err = p.CommitPolicy(r, changes)
	} else {
		var seq int64
		seq, err = l.p.AppendAudit(r)
		if err == nil && seq != r.Seq {
			err = ErrUncertain
		}
	}
	if err != nil {
		l.fault = err
		return Record{}, nil, err
	}
	l.records = append(l.records, r)
	l.last = r.Hash
	fn := l.onAdd
	r.Reasons = slices.Clone(r.Reasons)
	if fn == nil {
		return r, nil, nil
	}
	return r, func() { fn(r) }, nil
}

// List returns up to n records, newest first.
func (l *Log) List(n int) []Record {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []Record
	for i := len(l.records) - 1; i >= 0 && len(out) < n; i-- {
		r := l.records[i]
		r.Reasons = slices.Clone(r.Reasons)
		out = append(out, r)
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
	if l.fault != nil {
		return l.fault
	}
	prev := ""
	for i, r := range l.records {
		if r.Seq != int64(i+1) || r.PrevHash != prev || hashOf(r) != r.Hash {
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
