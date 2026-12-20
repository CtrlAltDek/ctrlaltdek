package store

import (
	"crypto/sha256"
	"encoding/json"
	"testing"

	"github.com/ctrlaltdek/ctrlaltdek/internal/audit"
	"github.com/ctrlaltdek/ctrlaltdek/internal/vault"
)

func TestViewClaimIsInsertOnlyAndSupportsCheckedCompletionAudit(t *testing.T) {
	s, err := Open(t.Context(), Config{Mode: Memory, Vault: vault.NewFixture(), Profile: testMemoryProfile})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	log, err := audit.Open(s)
	if err != nil {
		t.Fatal(err)
	}
	raw := json.RawMessage(`{"claim":"once"}`)
	if _, err := log.Commit(audit.Record{Kind: "view.patch.intent"}, []audit.Change{{Kind: "view-claim", ID: "request",
		After: raw}}); err != nil {
		t.Fatal(err)
	}
	before := sha256.Sum256(raw)
	if _, err := log.Commit(audit.Record{Kind: "view.patch.outcome"}, []audit.Change{{Kind: "view-claim", ID: "request",
		Before: before}}); err != nil {
		t.Fatal(err)
	}
	if _, err := log.Commit(audit.Record{Kind: "retry"}, []audit.Change{{Kind: "view-claim", ID: "request",
		Before: before, After: json.RawMessage(`{"claim":"again"}`)}}); err == nil {
		t.Fatal("consumed view claim was overwritten")
	}
	claims, err := s.LoadPolicy("view-claim")
	if err != nil || len(claims) != 1 || string(claims[0]) != string(raw) {
		t.Fatal("consumed claim changed")
	}
	if len(log.List(100)) != 2 {
		t.Fatal("failed overwrite appended audit")
	}
}
