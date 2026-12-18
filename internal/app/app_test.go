package app

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/broker"
	"github.com/ctrlaltdek/ctrlaltdek/internal/connector/httpsrc"
	"github.com/ctrlaltdek/ctrlaltdek/internal/store"
)

func httpCfg(id string) *httpsrc.Config {
	return &httpsrc.Config{Version: 1, Sources: []httpsrc.Endpoint{{ID: id, Title: "Status", Kind: "status", Format: "json",
		URL: "https://status.example.com/api.json", IntervalSeconds: 300, Classification: "public", ItemKind: "status",
		Fields: httpsrc.Fields{ID: "id", Title: "name"}}}}
}

func TestFixtureOnlyHasNoEgress(t *testing.T) {
	a, err := New(context.Background(), Config{Fixture: true, Store: store.Memory})
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	m := a.ModeInfo(context.Background())
	if len(m.LiveSources) != 0 || !strings.HasPrefix(m.Egress, "none") {
		t.Fatalf("mode: %+v", m)
	}
	for _, c := range a.Broker.Connections() {
		if !c.Simulated {
			t.Fatalf("non-simulated connection in fixture-only mode: %s", c.ID)
		}
	}
}

func TestHTTPSourcesAreLiveReadOnlyAndListedInEgress(t *testing.T) {
	a, err := New(context.Background(), Config{Fixture: true, Store: store.Memory, HTTPSources: httpCfg("ext-status")})
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	if m := a.ModeInfo(context.Background()); !strings.Contains(m.Label, "except LIVE read-only sources") {
		t.Fatalf("mode label hides live sources: %q", m.Label)
	}
	d, ok := a.Sched.Descriptor("ext-status")
	if !ok || d.Simulated || d.ConnectionID != "http-ext-status" {
		t.Fatalf("descriptor: %+v %v", d, ok)
	}
	var conn *broker.Connection
	for _, c := range a.Broker.Connections() {
		if c.ID == "http-ext-status" {
			c := c
			conn = &c
		}
	}
	if conn == nil || conn.Mode != broker.ModeReadOnly || conn.Simulated || len(conn.WriteOps) != 0 || conn.Egress[0] != "status.example.com" {
		t.Fatalf("connection: %+v", conn)
	}
	m := a.ModeInfo(context.Background())
	if len(m.LiveSources) != 1 || !strings.Contains(m.Egress, "status.example.com") {
		t.Fatalf("mode: %+v", m)
	}
	if ok, _ := a.Broker.ReadAllowed(d); !ok {
		t.Fatal("read-only connection not readable")
	}
	if _, err := a.Broker.SetConnectionMode("http-ext-status", broker.ModeDisabled, "operator"); err != nil {
		t.Fatal(err)
	}
	if ok, _ := a.Broker.ReadAllowed(d); ok {
		t.Fatal("disabled connection still readable")
	}
}

func TestHTTPSourceCannotShadowBuiltin(t *testing.T) {
	if _, err := New(context.Background(), Config{Fixture: true, Store: store.Memory, HTTPSources: httpCfg("forge-prs")}); err == nil {
		t.Fatal("http source shadowing a built-in source id was accepted")
	}
}

func TestDiskStoreRequiresOSVault(t *testing.T) {
	if _, err := New(context.Background(), Config{Fixture: true, Store: store.Disk, Dir: t.TempDir(), StorageVault: "fixture"}); err == nil {
		t.Fatal("disk store accepted a simulated vault")
	}
}

func TestLiveModeUnavailable(t *testing.T) {
	if _, err := New(context.Background(), Config{Fixture: false}); err != ErrLiveModeUnavailable {
		t.Fatalf("got %v", err)
	}
}

// An executed simulated action must push the updated fixture state, so the
// browser's list of simulated provider effects does not go stale.
func TestExecutionPublishesFixtureEffects(t *testing.T) {
	a, err := New(context.Background(), Config{Fixture: true, Store: store.Memory})
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	sub, _, _ := a.Hub.Subscribe(0)
	defer a.Hub.Unsubscribe(sub)
	act, err := a.Broker.ProposePublish(context.Background(), "agent:fake", &broker.PublishIntent{Common: broker.Common{ConnectionID: "discord-fixture"}, ChannelID: "fx-releases", Text: "hello"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Broker.Decide(context.Background(), act.ID, "operator", broker.DecideRequest{Choice: broker.GrantOnce, EffectiveDigest: act.Effective.Digest}); err != nil {
		t.Fatal(err)
	}
	deadline := time.After(2 * time.Second)
	for {
		select {
		case ev := <-sub.C:
			if ev.Type == "fixture" && strings.Contains(string(ev.Data), `"target":"fx-releases"`) {
				return
			}
		case <-deadline:
			t.Fatal("no fixture event with the new effect after execution")
		}
	}
}
