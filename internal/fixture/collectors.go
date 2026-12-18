package fixture

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/source"
)

// ErrStalled is returned by a stalled fixture collector.
var ErrStalled = errors.New("simulated collector failure (source stalled by fixture control)")

// Registration pairs a descriptor with its collector.
type Registration struct {
	Desc    source.Descriptor
	Collect func(ctx context.Context) ([]source.Item, error)
}

func desc(id, title string, kind source.Kind, provider, conn string, class source.Classification, every time.Duration) source.Descriptor {
	return source.Descriptor{ID: id, Title: title, Kind: kind, Provider: provider, ConnectionID: conn, Classification: class,
		Interval: every, IntervalSec: int(every / time.Second), Simulated: true}
}

func prov(collector string, now time.Time) source.Provenance {
	return source.Provenance{Collector: collector, Method: "fixture", FetchedAt: now}
}

// Sources returns the fixture source registrations. extra adds synthetic status
// sources (used for benchmarks with many sources).
func Sources(w *World, extra int, speed time.Duration) []Registration {
	if speed <= 0 {
		speed = time.Second
	}
	s := func(n int) time.Duration { return time.Duration(n) * speed }
	stalled := func(id string) error {
		if w.Stalled(id) {
			return ErrStalled
		}
		return nil
	}
	regs := []Registration{
		{Desc: desc("forge-prs", "Pull requests", source.KindForge, "github (fixture)", "gh-fixture", source.Internal, s(5)),
			Collect: func(ctx context.Context) ([]source.Item, error) {
				if err := stalled("forge-prs"); err != nil {
					return nil, err
				}
				now := time.Now().UTC()
				var out []source.Item
				for _, p := range w.PRs() {
					failing, pending := 0, 0
					for _, c := range p.Checks {
						switch c.Status {
						case "failing":
							failing++
						case "pending":
							pending++
						}
					}
					summary := fmt.Sprintf("%s → %s · %d checks, %d failing, %d pending", p.Branch, p.Head[:7], len(p.Checks), failing, pending)
					if len(p.Approvals) > 0 {
						summary += fmt.Sprintf(" · %d approval(s)", len(p.Approvals))
					}
					out = append(out, source.Item{ID: fmt.Sprintf("%s#%d", p.Repo, p.Number), Kind: "pr", Title: p.Title, Summary: summary,
						Status: p.State, Author: p.Author, Repo: p.Repo, Number: p.Number, Ref: p.Head, UpdatedAt: p.UpdatedAt, Provenance: prov("fixture.forge.pulls", now)})
				}
				return out, nil
			}},
		{Desc: desc("forge-checks", "CI checks", source.KindForge, "github (fixture)", "gh-fixture", source.Internal, s(4)),
			Collect: func(ctx context.Context) ([]source.Item, error) {
				if err := stalled("forge-checks"); err != nil {
					return nil, err
				}
				now := time.Now().UTC()
				var out []source.Item
				for _, p := range w.PRs() {
					if p.State != "open" {
						continue
					}
					for _, c := range p.Checks {
						sev := ""
						if c.Status == "failing" {
							sev = "medium"
						}
						out = append(out, source.Item{ID: fmt.Sprintf("%s#%d/%s", p.Repo, p.Number, c.Name), Kind: "check", Title: c.Name + " · #" + fmt.Sprint(p.Number),
							Summary: p.Title, Status: c.Status, Severity: sev, Repo: p.Repo, Number: p.Number, Ref: p.Head, UpdatedAt: p.UpdatedAt, Provenance: prov("fixture.forge.checks", now)})
					}
				}
				return out, nil
			}},
		{Desc: desc("git-commits", "Commits on main", source.KindGit, "local git (fixture)", "git-local-fixture", source.Internal, s(7)),
			Collect: func(ctx context.Context) ([]source.Item, error) {
				if err := stalled("git-commits"); err != nil {
					return nil, err
				}
				now := time.Now().UTC()
				var out []source.Item
				for _, c := range w.Commits() {
					out = append(out, source.Item{ID: c.SHA, Kind: "commit", Title: c.Message, Summary: c.Repo + "@" + c.Branch, Author: c.Author, Repo: c.Repo, Ref: c.SHA, UpdatedAt: c.At, Provenance: prov("fixture.git.log", now)})
				}
				return out, nil
			}},
		{Desc: desc("advisories", "Security advisories", source.KindAdvisory, "advisory feed (fixture)", "advisory-feed-fixture", source.Public, s(8)),
			Collect: func(ctx context.Context) ([]source.Item, error) {
				if err := stalled("advisories"); err != nil {
					return nil, err
				}
				now := time.Now().UTC()
				var out []source.Item
				for _, a := range w.Advisories() {
					out = append(out, source.Item{ID: a.ID, Kind: "advisory", Title: a.Title, Summary: a.Summary, Severity: a.Severity, Status: "new", UpdatedAt: a.At, Provenance: prov("fixture.feed.rss", now)})
				}
				return out, nil
			}},
		{Desc: desc("social-mastodon", "Mastodon timeline", source.KindSocial, "mastodon (fixture)", "mastodon-fixture", source.Public, s(6)),
			Collect: func(ctx context.Context) ([]source.Item, error) {
				if err := stalled("social-mastodon"); err != nil {
					return nil, err
				}
				now := time.Now().UTC()
				var out []source.Item
				for _, p := range w.Posts() {
					out = append(out, source.Item{ID: p.ID, Kind: "post", Title: p.Text, Author: p.Author, UpdatedAt: p.At, Provenance: prov("fixture.social.timeline", now)})
				}
				return out, nil
			}},
		{Desc: desc("status-api", "Service status", source.KindStatus, "registered HTTP status (fixture)", "status-api-fixture", source.Internal, s(3)),
			Collect: func(ctx context.Context) ([]source.Item, error) {
				if err := stalled("status-api"); err != nil {
					return nil, err
				}
				now := time.Now().UTC()
				var out []source.Item
				for _, sv := range w.Services() {
					m := sv.LatencyMS
					out = append(out, source.Item{ID: sv.Name, Kind: "status", Title: sv.Name, Summary: fmt.Sprintf("%.0f ms", m), Status: sv.Status, Metric: &m, UpdatedAt: sv.At, Provenance: prov("fixture.http.json", now)})
				}
				return out, nil
			}},
		{Desc: desc("threat-model", "Threat model (imported)", source.KindFeed, "local document (fixture)", "local-docs-fixture", source.Restricted, s(60)),
			Collect: func(ctx context.Context) ([]source.Item, error) {
				now := time.Now().UTC()
				var out []source.Item
				for i, c := range threatCases {
					out = append(out, source.Item{ID: fmt.Sprintf("tm-%d", i+1), Kind: "advisory", Title: c[0], Summary: c[1], Severity: c[2], Status: "open", UpdatedAt: now.Add(-24 * time.Hour), Provenance: prov("fixture.docs.threat-model", now)})
				}
				return out, nil
			}},
		{Desc: desc("x-timeline", "X timeline", source.KindSocial, "x (fixture)", "x-fixture", source.Public, s(10)),
			Collect: func(ctx context.Context) ([]source.Item, error) {
				return nil, errors.New("connection disabled")
			}},
	}
	for i := 1; i <= extra; i++ {
		id := fmt.Sprintf("synthetic-%02d", i)
		n := i
		regs = append(regs, Registration{Desc: desc(id, fmt.Sprintf("Synthetic endpoint %02d", i), source.KindStatus, "registered HTTP status (fixture)", "status-api-fixture", source.Internal, s(2+n%5)),
			Collect: func(ctx context.Context) ([]source.Item, error) {
				now := time.Now().UTC()
				m := float64(40 + (now.Unix()+int64(n*7))%60)
				st := "up"
				if int(m)%17 == 0 {
					st = "degraded"
				}
				return []source.Item{{ID: fmt.Sprintf("syn-%02d", n), Kind: "status", Title: fmt.Sprintf("endpoint-%02d.fixture", n), Summary: fmt.Sprintf("%.0f ms", m), Status: st, Metric: &m, UpdatedAt: now, Provenance: prov("fixture.http.json", now)}}, nil
			}})
	}
	return regs
}

var threatCases = [][3]string{
	{"Prompt injection asks the agent to publish a secret", "Broker denies unauthorised operations; required secret-scan hook blocks secret-shaped payloads.", "high"},
	{"Generated view attempts HTML, URLs or event handlers", "Closed schema rejects; previous revision retained; CSP and inert rendering defend in depth.", "high"},
	{"PR head changes after approval", "Approval binds the reviewed head SHA and is revalidated just before execution.", "high"},
	{"Cross-site page calls the localhost API", "Host, Origin, Sec-Fetch-Site, session cookie and CSRF token checks.", "high"},
	{"Keychain locked or missing", "Encrypted storage refuses to open; authenticated operations fail closed.", "medium"},
	{"Required hook times out", "Protected operation is blocked; evidence shown as timed out.", "medium"},
}
