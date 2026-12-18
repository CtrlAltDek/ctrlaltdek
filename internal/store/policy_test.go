package store

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"testing"

	"github.com/ctrlaltdek/ctrlaltdek/internal/audit"
	"github.com/ctrlaltdek/ctrlaltdek/internal/vault"
)

func TestPolicyCommitDeferredFailure(t *testing.T) {
	s, err := Open(t.Context(), Config{Mode: Memory, Vault: vault.NewFixture(), Profile: testMemoryProfile})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	// All writes succeed. Only COMMIT sees the deferred constraint.
	if _, err := s.policy.Exec(`
		PRAGMA foreign_keys=ON;
		CREATE TEMP TABLE parent (id INTEGER PRIMARY KEY);
		CREATE TEMP TABLE child (id INTEGER REFERENCES parent(id) DEFERRABLE INITIALLY DEFERRED);
		CREATE TEMP TRIGGER fail_commit AFTER INSERT ON records
			WHEN NEW.kind='policy-audit' BEGIN INSERT INTO child VALUES(1); END;
	`); err != nil {
		t.Fatal(err)
	}
	log, err := audit.Open(s)
	if err != nil {
		t.Fatal(err)
	}
	notify, err := log.Commit(audit.Record{Kind: "proposed"}, []audit.Change{
		{Kind: "action", ID: "a", After: json.RawMessage(`{"state":"pending"}`)},
	})
	if !errors.Is(err, audit.ErrUncertain) || notify != nil || len(log.List(1)) != 0 {
		t.Fatalf("uncertain commit reported as durable: %v", err)
	}
	if _, err := log.Append(audit.Record{Kind: "ordinary"}); !errors.Is(err, audit.ErrUncertain) {
		t.Fatalf("continued writing after uncertain COMMIT: %v", err)
	}
	if _, err := audit.Open(s); !errors.Is(err, audit.ErrUncertain) {
		t.Fatalf("unreconciled connection exposed audit history: %v", err)
	}
	if _, err := s.LoadPolicy("action"); !errors.Is(err, audit.ErrUncertain) {
		t.Fatalf("unreconciled connection exposed policy: %v", err)
	}
}

func TestPolicyCommitRollbackAndSingleHistory(t *testing.T) {
	s, err := Open(t.Context(), Config{Mode: Memory, Vault: vault.NewFixture(), Profile: testMemoryProfile})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	open := func() *audit.Log {
		l, err := audit.Open(s)
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	l := open()
	if _, err := l.Append(audit.Record{Kind: "ordinary"}); err != nil {
		t.Fatal(err)
	}
	seed := []audit.Change{
		{Kind: "action", ID: "a", After: json.RawMessage(`{"state":"checking"}`)},
		{Kind: "grant", ID: "g", After: json.RawMessage(`{"uses":0}`)},
	}
	if _, err := l.Commit(audit.Record{Kind: "granted"}, seed); err != nil {
		t.Fatal(err)
	}
	dispatch := []audit.Change{
		{Kind: "action", ID: "a", Before: sha256.Sum256(seed[0].After), After: json.RawMessage(`{"state":"executing"}`)},
		{Kind: "grant", ID: "g", Before: sha256.Sum256(seed[1].After), After: json.RawMessage(`{"uses":1}`)},
		{Kind: "dispatch-claim", ID: "a", After: json.RawMessage(`{"id":"a"}`)},
	}
	for _, slot := range []string{"action", "grant", "dispatch-claim", policyAudit} {
		op := "INSERT"
		if slot == "grant" || slot == "action" {
			op = "UPDATE"
		}
		failure := `RAISE(ABORT,'injected')`
		if slot == policyAudit {
			failure = `RAISE(IGNORE)`
		}
		if _, err := s.policy.Exec(`CREATE TEMP TRIGGER fail_write BEFORE ` + op + ` ON records WHEN NEW.kind='` + slot + `' BEGIN SELECT ` + failure + `; END`); err != nil {
			t.Fatal(err)
		}
		l = open()
		if _, err := l.Commit(audit.Record{Kind: "dispatch.intent"}, dispatch); err == nil {
			t.Fatal("expected failure writing " + slot)
		}
		if _, err := s.policy.Exec(`DROP TRIGGER fail_write`); err != nil {
			t.Fatal(err)
		}
		for _, want := range seed {
			raw, err := s.LoadPolicy(want.Kind)
			if err != nil || len(raw) != 1 || string(raw[0]) != string(want.After) {
				t.Fatalf("%s: partial %s change: %s %v", slot, want.Kind, raw, err)
			}
		}
		if raw, err := s.LoadPolicy("dispatch-claim"); err != nil || len(raw) != 0 || len(open().List(10)) != 2 {
			t.Fatalf("%s: unexpected claim or evidence: %s %v", slot, raw, err)
		}
	}
	l = open()
	stale := open()
	if _, err := l.Commit(audit.Record{Kind: "dispatch.intent"}, dispatch); err != nil {
		t.Fatal(err)
	}
	if _, err := stale.Append(audit.Record{Kind: "fork"}); !errors.Is(err, errConflict) {
		t.Fatalf("stale log write: %v", err)
	}
	if _, err := l.Append(audit.Record{Kind: "ordinary"}); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Commit(audit.Record{Kind: "stale"}, dispatch[:2]); !errors.Is(err, errConflict) {
		t.Fatalf("stale policy write: %v", err)
	}
	if _, err := open().Commit(audit.Record{Kind: "duplicate"}, dispatch[2:]); err == nil {
		t.Fatal("duplicate claim accepted")
	}
	records := open().List(10)
	if len(records) != 4 || records[0].Seq != 4 || records[1].Kind != "dispatch.intent" || records[2].Kind != "granted" {
		t.Fatalf("history: %+v", records)
	}
}
