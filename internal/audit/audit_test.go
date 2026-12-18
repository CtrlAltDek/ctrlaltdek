package audit

import (
	"strings"
	"testing"
)

func TestChainAndRedaction(t *testing.T) {
	p := &MemoryPersister{}
	l, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	r, _ := l.Append(Record{Kind: "proposed", Actor: "agent:fake", Reasons: []string{"payload contained ghp_ABCDEFGHIJKLMNOPQRSTUVWX123456"}})
	if strings.Contains(r.Reasons[0], "ghp_") || !strings.Contains(r.Reasons[0], "[REDACTED]") {
		t.Fatalf("not redacted: %q", r.Reasons[0])
	}
	l.Append(Record{Kind: "decided", Actor: "operator"})
	if err := l.Verify(); err != nil {
		t.Fatal(err)
	}
	l2, err := Open(p)
	if err != nil || len(l2.List(10)) != 2 {
		t.Fatalf("reload %v", err)
	}
	// Tamper with a persisted record.
	p.Recs[0] = []byte(strings.Replace(string(p.Recs[0]), "agent:fake", "operator", 1))
	if _, err := Open(p); err == nil {
		t.Fatal("tampered chain accepted")
	}
}
