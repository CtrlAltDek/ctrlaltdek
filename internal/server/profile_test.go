package server

import (
	"bufio"
	"context"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/app"
	"github.com/ctrlaltdek/ctrlaltdek/internal/profile"
	"github.com/ctrlaltdek/ctrlaltdek/internal/store"
)

func newLiveHarness(t *testing.T) *harness {
	t.Helper()
	a, err := app.New(context.Background(), app.Config{Mode: profile.Live, Store: store.Memory})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close() })
	ts := httptest.NewUnstartedServer(nil)
	host := ts.Listener.Addr().String()
	s := New(a, testStatic, Options{AllowedHosts: []string{host}})
	ts.Config.Handler = s
	ts.Start()
	t.Cleanup(ts.Close)
	jar, _ := cookiejar.New(nil)
	return &harness{t: t, srv: s, ts: ts, app: a, client: &http.Client{Jar: jar}, origin: "http://" + host}
}

func TestLiveBrokerHasNoLabRoutes(t *testing.T) {
	h := newLiveHarness(t)
	for _, r := range h.srv.Routes() {
		if r.FixtureOnly || strings.HasPrefix(r.Path, "/v1/fixture") {
			t.Fatalf("live broker registered lab route %s %s", r.Method, r.Path)
		}
	}
	h.pair()
	if r := h.do("POST", "/v1/fixture/control", map[string]string{"control": "vault", "state": "missing"}, nil); r.StatusCode != http.StatusNotFound {
		t.Fatalf("lab control on a live broker: %d", r.StatusCode)
	}
	var health map[string]any
	decodeBody(t, h.do("GET", "/healthz", nil, nil), &health)
	if health["fixture"] != false || health["mode"] != "live" {
		t.Fatalf("healthz %v", health)
	}
	var snap map[string]any
	decodeBody(t, h.do("GET", "/v1/read/snapshot", nil, nil), &snap)
	if snap["fixture"] != nil || snap["stream"] != h.app.Hub.Stream() || len(snap["agentExamples"].([]any)) != 0 {
		t.Fatalf("live snapshot fixture=%v stream=%v examples=%v", snap["fixture"], snap["stream"], snap["agentExamples"])
	}

	fx := newHarness(t)
	if n := countFixtureRoutes(fx.srv.Routes()); n == 0 {
		t.Fatal("fixture broker lost its lab routes")
	}
}

func countFixtureRoutes(rs []Route) (n int) {
	for _, r := range rs {
		if r.FixtureOnly {
			n++
		}
	}
	return n
}

// A browser reconnecting with an event ID from another process or profile is
// told to resync, even when the number is valid on this hub.
func TestForeignEventStreamCursorResyncs(t *testing.T) {
	h := newHarness(t)
	h.pair()
	for i := 0; i < 5; i++ {
		h.app.Hub.Publish("test", i)
	}
	stream := h.app.Hub.Stream()
	cases := map[string]func(*http.Request){
		"foreign Last-Event-ID": func(r *http.Request) { r.Header.Set("Last-Event-ID", "0123456789abcdef:2") },
		"bare Last-Event-ID":    func(r *http.Request) { r.Header.Set("Last-Event-ID", "2") },
		"foreign query cursor":  func(r *http.Request) { r.URL.RawQuery = "cursor=2&stream=0123456789abcdef" },
	}
	for name, mod := range cases {
		if got := firstEvent(t, h, mod); got != "event: resync" {
			t.Fatalf("%s: first event %q", name, got)
		}
	}
	if got := firstEvent(t, h, func(r *http.Request) { r.Header.Set("Last-Event-ID", stream+":2") }); got != "id: "+stream+":3" {
		t.Fatalf("own stream resume: first event %q", got)
	}
}

func firstEvent(t *testing.T, h *harness, mod func(*http.Request)) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", h.ts.URL+"/v1/read/events", nil)
	mod(req)
	resp, err := h.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	sc := bufio.NewScanner(resp.Body)
	for sc.Scan() {
		if l := sc.Text(); strings.HasPrefix(l, "event: ") || strings.HasPrefix(l, "id: ") {
			return l
		}
	}
	return ""
}
