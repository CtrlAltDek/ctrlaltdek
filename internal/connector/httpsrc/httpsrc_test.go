package httpsrc

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ctrlaltdek/ctrlaltdek/internal/netguard"
	"github.com/ctrlaltdek/ctrlaltdek/internal/source"
)

const goodConfig = `{"version":1,"sources":[{"id":"gh-status","title":"GitHub status","kind":"status","format":"json",
 "url":"https://www.githubstatus.com/api/v2/components.json","intervalSeconds":300,"classification":"public","itemKind":"status",
 "itemsPath":"components","fields":{"id":"id","title":"name","status":"status","updatedAt":"updated_at"},
 "statusMap":{"operational":"up","degraded_performance":"degraded","partial_outage":"degraded","major_outage":"down"},
 "linkOrigins":["https://www.githubstatus.com"]}]}`

func writeConfig(t *testing.T, s string) string {
	p := filepath.Join(t.TempDir(), "sources.json")
	if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadValidConfig(t *testing.T) {
	c, err := Load(writeConfig(t, goodConfig))
	if err != nil {
		t.Fatal(err)
	}
	e := c.Sources[0]
	if e.Host() != "www.githubstatus.com" || ConnectionID(e.ID) != "http-gh-status" {
		t.Fatalf("host/connection: %s %s", e.Host(), ConnectionID(e.ID))
	}
	d := e.Descriptor()
	if d.Simulated || d.Classification != source.Public || d.IntervalSec != 300 {
		t.Fatalf("descriptor: %+v", d)
	}
}

func TestConfigRejectsUnsafeOrAmbiguousEntries(t *testing.T) {
	mut := func(old, new string) string { return strings.Replace(goodConfig, old, new, 1) }
	cases := map[string]string{
		"plain http":          mut(`"https://www.githubstatus.com/api`, `"http://www.githubstatus.com/api`),
		"userinfo":            mut(`"https://www.githubstatus.com/api`, `"https://u:p@www.githubstatus.com/api`),
		"file scheme":         mut(`"https://www.githubstatus.com/api/v2/components.json"`, `"file:///etc/passwd"`),
		"method field":        mut(`"format":"json",`, `"format":"json","method":"POST",`),
		"headers field":       mut(`"format":"json",`, `"format":"json","headers":{"Authorization":"x"},`),
		"interval too short":  mut(`"intervalSeconds":300`, `"intervalSeconds":5`),
		"bad path":            mut(`"itemsPath":"components"`, `"itemsPath":"components[0]"`),
		"unknown status":      mut(`"operational":"up"`, `"operational":"great"`),
		"bad classification":  mut(`"classification":"public"`, `"classification":"secret"`),
		"link origin path":    mut(`"https://www.githubstatus.com"]`, `"https://www.githubstatus.com/x"]`),
		"duplicate key":       mut(`"format":"json",`, `"format":"json","Format":"rss",`),
		"wrong version":       mut(`"version":1`, `"version":2`),
		"missing title map":   mut(`"title":"name",`, ``),
		"fields for rss feed": mut(`"format":"json"`, `"format":"rss"`),
	}
	for name, cfg := range cases {
		if _, err := Load(writeConfig(t, cfg)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestParseJSONMapping(t *testing.T) {
	c, _ := Load(writeConfig(t, goodConfig))
	body := `{"components":[
	 {"id":"a","name":"API Requests","status":"operational","updated_at":"2026-12-18T10:00:00Z"},
	 {"id":"b","name":"Actions","status":"major_outage"},
	 {"id":"","name":"no id"},
	 {"id":"c","name":"Pages","status":"something_new"}]}`
	items, err := parseJSON(c.Sources[0], []byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 3 || items[0].Status != "up" || items[1].Status != "down" || items[0].UpdatedAt.IsZero() {
		t.Fatalf("items: %+v", items)
	}
	// Unknown statuses survive parsing but are dropped by source normalisation.
	items[2].Normalise(c.Sources[0].Descriptor())
	if items[2].Status != "" {
		t.Fatalf("unknown status kept: %q", items[2].Status)
	}
	if _, err := parseJSON(c.Sources[0], []byte(`{"components":{}}`)); err == nil {
		t.Fatal("non-array itemsPath accepted")
	}
	if _, err := parseJSON(c.Sources[0], []byte(`{"components":[]} {"x":1}`)); err == nil {
		t.Fatal("trailing JSON accepted")
	}
}

func TestParseFeeds(t *testing.T) {
	rss := `<?xml version="1.0"?><rss version="2.0"><channel><title>t</title>
	<item><title>CVE-2026-0001 in parser</title><link>https://example.com/a</link><guid>a</guid><pubDate>Fri, 18 Dec 2026 09:00:00 +0000</pubDate><description>&lt;p&gt;Upgrade &lt;b&gt;now&lt;/b&gt;&lt;/p&gt;</description></item>
	<item><title>No id</title></item></channel></rss>`
	e := Endpoint{ID: "news", Format: "rss", ItemKind: "advisory"}
	items, err := parseFeed(e, []byte(rss))
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || items[0].Summary != "Upgrade now" || items[0].UpdatedAt.IsZero() {
		t.Fatalf("rss: %+v", items)
	}
	atom := `<feed xmlns="http://www.w3.org/2005/Atom"><entry><title>Release 1.2</title><id>tag:x,2026:1</id>
	<updated>2026-12-18T09:00:00Z</updated><link rel="alternate" href="https://example.com/r"/><author><name>deksy</name></author></entry></feed>`
	e.Format = "atom"
	items, err = parseFeed(e, []byte(atom))
	if err != nil || len(items) != 1 || items[0].URL != "https://example.com/r" || items[0].Author != "deksy" {
		t.Fatalf("atom: %+v %v", items, err)
	}
}

func TestFeedRejectsEntityExpansion(t *testing.T) {
	bomb := `<?xml version="1.0"?><!DOCTYPE r [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;&a;">]>
	<rss><channel><item><title>&b;</title><guid>x</guid></item></channel></rss>`
	if _, err := parseFeed(Endpoint{Format: "rss", ItemKind: "post"}, []byte(bomb)); err == nil {
		t.Fatal("custom entities were expanded")
	}
}

func TestCollectorUsesGuardedClient(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
			t.Errorf("unexpected request: %s %v", r.Method, r.Header)
		}
		_, _ = w.Write([]byte(`{"components":[{"id":"a","name":"API","status":"operational"}]}`))
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	c, _ := Load(writeConfig(t, goodConfig))
	e := c.Sources[0]
	e.URL = srv.URL + "/api"

	guarded, _ := netguard.New(netguard.Policy{AllowedHosts: []string{u.Host}, AllowHTTP: true})
	if _, err := Collector(e, guarded)(context.Background()); err == nil {
		t.Fatal("loopback endpoint reachable with default address policy")
	}
	testOnly, _ := netguard.New(netguard.Policy{AllowedHosts: []string{u.Host}, AllowHTTP: true, AllowAddr: func(a netip.Addr) bool { return a.IsLoopback() }})
	items, err := Collector(e, testOnly)(context.Background())
	if err != nil || len(items) != 1 || items[0].Provenance.Method != "http" || items[0].Status != "up" {
		t.Fatalf("items %+v err %v", items, err)
	}
}
