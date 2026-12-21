package copilotauth

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"strconv"
	"sync"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/audit"
	"github.com/ctrlaltdek/ctrlaltdek/internal/profile"
	"github.com/ctrlaltdek/ctrlaltdek/internal/schema"
)

const (
	trialBindingSlot  = "copilot-binding"
	trialConsentTerms = "synthetic-copilot-trial-v1"
)

type trialBinding struct {
	Profile    profile.Identity `json:"profile"`
	Subject    string           `json:"subject"`
	Terms      string           `json:"terms"`
	ApprovedAt time.Time        `json:"approvedAt"`
}

// TrialSelection records the single GitHub account selected for a trial.
// The encrypted binding and its audit entry commit together.
type TrialSelection struct {
	mu         sync.Mutex
	id         profile.Identity
	store      audit.PolicyStore
	log        *audit.Log
	subject    string
	approvedAt time.Time
}

func NewTrialSelection(id profile.Identity, store audit.PolicyStore, log *audit.Log) (*TrialSelection, error) {
	bound, ok := store.(interface{ Profile() profile.Identity })
	if !ok || isNil(store) || id.Validate() != nil || id.Mode != profile.Live || !id.Persistent ||
		id.Operator != profile.LocalOperator || bound.Profile() != id || log == nil || !log.Uses(store) {
		return nil, ErrInvalid
	}
	raws, err := store.LoadPolicy(trialBindingSlot)
	if err != nil || len(raws) > 1 {
		return nil, ErrUnavailable
	}
	var selected trialBinding
	var digest string
	if len(raws) == 1 {
		if schema.UnmarshalStrict(raws[0], schema.Limits{MaxBytes: 4096, MaxDepth: 6, MaxTokens: 100}, &selected) != nil ||
			selected.Profile != id || !numericSubject(selected.Subject) || selected.Terms != trialConsentTerms ||
			selected.ApprovedAt.IsZero() || selected.ApprovedAt.After(time.Now()) {
			return nil, ErrUnavailable
		}
		sum := sha256.Sum256(raws[0])
		digest = hex.EncodeToString(sum[:])
	}
	count := 0
	for _, entry := range log.List(math.MaxInt) {
		if entry.Kind == "copilot.binding.selected" {
			count++
			if entry.Simulated || entry.PayloadDigest != digest || entry.Actor != string(id.Operator) {
				return nil, ErrUnavailable
			}
		}
	}
	if count != len(raws) {
		return nil, ErrUnavailable
	}
	return &TrialSelection{id: id, store: store, log: log, subject: selected.Subject, approvedAt: selected.ApprovedAt}, nil
}

func numericSubject(subject string) bool {
	id, err := strconv.ParseUint(subject, 10, 64)
	return err == nil && id != 0 && strconv.FormatUint(id, 10) == subject
}

func (s *TrialSelection) Subject() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.subject
}

// ApprovalTime returns when the operator accepted the recorded trial terms.
func (s *TrialSelection) ApprovalTime() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.approvedAt
}

// Select is idempotent for the chosen account and refuses a different one.
func (s *TrialSelection) Select(subject string, accepted bool) error {
	if s == nil || !accepted || !numericSubject(subject) {
		return ErrInvalid
	}
	s.mu.Lock()
	if s.subject != "" {
		if s.subject == subject {
			s.mu.Unlock()
			return nil
		}
		s.mu.Unlock()
		return errors.New("copilotauth: trial is bound to another account")
	}
	approvedAt := time.Now().UTC()
	raw, err := json.Marshal(trialBinding{Profile: s.id, Subject: subject, Terms: trialConsentTerms, ApprovedAt: approvedAt})
	if err != nil {
		s.mu.Unlock()
		return err
	}
	sum := sha256.Sum256(raw)
	notify, err := s.log.Commit(audit.Record{
		Kind: "copilot.binding.selected", Actor: string(s.id.Operator),
		Outcome: "selected", PayloadDigest: hex.EncodeToString(sum[:]),
	}, []audit.Change{{Kind: trialBindingSlot, ID: "selected", After: raw}})
	if err != nil {
		s.mu.Unlock()
		return err
	}
	s.subject = subject
	s.approvedAt = approvedAt
	s.mu.Unlock()
	if notify != nil {
		notify()
	}
	return nil
}
