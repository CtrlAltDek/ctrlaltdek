package collect

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/events"
	"github.com/ctrlaltdek/ctrlaltdek/internal/fixture"
	"github.com/ctrlaltdek/ctrlaltdek/internal/source"
)

func allow(source.Descriptor) (bool, string) { return true, "" }

func TestRegisterAfterRunStartsCollector(t *testing.T) {
	s := NewScheduler(events.NewHub(16, 16), allow, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s.Run(ctx)
	called := make(chan struct{}, 1)
	s.Register(source.Descriptor{ID: "later", Interval: time.Minute}, func(context.Context) ([]source.Item, error) {
		called <- struct{}{}
		return nil, nil
	})
	select {
	case <-called:
	case <-time.After(2 * time.Second):
		t.Fatal("collector registered after Run did not start")
	}
}

func TestIncrementalDeltasAndSanitisation(t *testing.T) {
	hub := events.NewHub(64, 64)
	s := NewScheduler(hub, allow, nil)
	n := 0
	s.Register(source.Descriptor{ID: "src", Interval: time.Second, Classification: source.Public, Simulated: true}, func(ctx context.Context) ([]source.Item, error) {
		n++
		items := []source.Item{{ID: "a", Kind: "post", Title: "hello\u202Eworld\n<script>", URL: "javascript:alert(1)"}, {ID: "b", Kind: "bogus", Title: "b"}}
		if n > 1 {
			items[1].Title = "b2"
		}
		if n > 2 {
			items = items[:1]
		}
		return items, nil
	})
	sub, _, _ := hub.Subscribe(0)
	ctx := context.Background()

	s.RefreshNow(ctx, "src")
	d := next(t, sub)
	if len(d.Upserts) != 2 || d.State.Freshness != source.Live {
		t.Fatalf("first delta %+v", d)
	}
	a := d.Upserts[0]
	if a.ID != "a" {
		a = d.Upserts[1]
	}
	if a.Title != "helloworld <script>" || a.URL != "" || !a.Provenance.Simulated || a.Provenance.SourceID != "src" {
		t.Fatalf("not sanitised: %+v", a)
	}

	s.RefreshNow(ctx, "src")
	d = next(t, sub)
	if len(d.Upserts) != 1 || d.Upserts[0].ID != "b" || d.Upserts[0].Kind != "post" {
		t.Fatalf("second delta should only carry the changed item: %+v", d)
	}

	s.RefreshNow(ctx, "src")
	d = next(t, sub)
	if len(d.Removed) != 1 || d.Removed[0] != "b" || len(d.Upserts) != 0 {
		t.Fatalf("third delta %+v", d)
	}

	before := hub.Cursor()
	s.RefreshNow(ctx, "src")
	if hub.Cursor() != before {
		t.Fatal("unchanged refresh published an event")
	}
}

func TestFreshnessStates(t *testing.T) {
	hub := events.NewHub(64, 64)
	enabled := true
	s := NewScheduler(hub, func(source.Descriptor) (bool, string) {
		if !enabled {
			return false, "connection disabled"
		}
		return true, ""
	}, nil)
	clock := time.Unix(1_800_000_000, 0)
	s.now = func() time.Time { return clock }
	fail := false
	s.Register(source.Descriptor{ID: "src", Interval: 10 * time.Second}, func(ctx context.Context) ([]source.Item, error) {
		if fail {
			return nil, fixture.ErrStalled
		}
		return []source.Item{{ID: "x", Kind: "status", Title: "x"}}, nil
	})
	s.Seed("src", Snapshot{Items: []source.Item{{ID: "old", Title: "old"}}, LastSuccess: clock.Add(-time.Second)})
	if st := state(s); st != source.Cached {
		t.Fatalf("seeded state %s", st)
	}
	s.RefreshNow(context.Background(), "src")
	if st := state(s); st != source.Live {
		t.Fatalf("after refresh %s", st)
	}
	fail = true
	s.RefreshNow(context.Background(), "src")
	if st := state(s); st != source.Errored {
		t.Fatalf("after failure %s", st)
	}
	clock = clock.Add(2 * time.Minute)
	if st := state(s); st != source.Stale {
		t.Fatalf("after time passes %s", st)
	}
	enabled = false
	if st := state(s); st != source.Disabled {
		t.Fatalf("disabled connection %s", st)
	}
}

func TestFixtureRefreshesNeverNeedAgent(t *testing.T) {
	hub := events.NewHub(256, 256)
	s := NewScheduler(hub, allow, nil)
	w := fixture.NewWorld(1)
	for _, r := range fixture.Sources(w, 3, time.Millisecond) {
		s.Register(r.Desc, r.Collect)
	}
	for i := 0; i < 5; i++ {
		w.Advance()
		for _, id := range []string{"forge-prs", "forge-checks", "advisories", "social-mastodon", "status-api", "synthetic-01"} {
			s.RefreshNow(context.Background(), id)
		}
	}
	if s.Refreshes() != 30 {
		t.Fatalf("refreshes %d", s.Refreshes())
	}
	_, _, items := s.Snapshot()
	if len(items["forge-prs"]) != 4 || len(items["status-api"]) != 3 {
		t.Fatalf("items %d %d", len(items["forge-prs"]), len(items["status-api"]))
	}
}

func state(s *Scheduler) source.Freshness {
	_, st, _ := s.Snapshot()
	return st[0].Freshness
}

func next(t *testing.T, sub *events.Sub) Delta {
	t.Helper()
	select {
	case ev := <-sub.C:
		var d Delta
		if err := json.Unmarshal(ev.Data, &d); err != nil {
			t.Fatal(err)
		}
		return d
	case <-time.After(time.Second):
		t.Fatal("no event")
	}
	return Delta{}
}
