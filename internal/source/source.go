// Package source defines registered source descriptors and normalised observations.
//
// All collected content is untrusted. Collectors must sanitise text, bound sizes
// and attach provenance before items reach the view service or an agent.
package source

import (
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"strings"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/schema"
)

// Kind is the collector family of a source.
type Kind string

const (
	KindGit      Kind = "git"
	KindForge    Kind = "forge"
	KindHTTP     Kind = "http"
	KindFeed     Kind = "feed"
	KindSocial   Kind = "social"
	KindStatus   Kind = "status"
	KindAdvisory Kind = "advisory"
)

// Classification describes how sensitive a source's data is.
type Classification string

const (
	Public     Classification = "public"
	Internal   Classification = "internal"
	Restricted Classification = "restricted"
)

// ClassificationRank orders classifications from least to most sensitive.
func ClassificationRank(c Classification) int {
	switch c {
	case Public:
		return 0
	case Internal:
		return 1
	case Restricted:
		return 2
	}
	return 3 // unknown is treated as most sensitive
}

// Descriptor is a registered (operator-approved) source. Views reference sources
// only by ID; they can never supply URLs or credentials.
type Descriptor struct {
	ID             string         `json:"id"`
	Title          string         `json:"title"`
	Kind           Kind           `json:"kind"`
	Provider       string         `json:"provider"`
	ConnectionID   string         `json:"connectionId"`
	Classification Classification `json:"classification"`
	Interval       time.Duration  `json:"-"`
	IntervalSec    int            `json:"intervalSeconds"`
	Simulated      bool           `json:"simulated"`
	// LinkOrigins lists https origins that item links may point to.
	LinkOrigins []string `json:"-"`
}

// Item kinds and statuses form closed sets so view queries stay bounded.
var (
	ItemKinds    = []string{"pr", "check", "commit", "advisory", "post", "status", "release"}
	ItemStatuses = []string{"open", "merged", "closed", "passing", "failing", "pending", "up", "degraded", "down", "new"}
	Severities   = []string{"info", "low", "medium", "high", "critical"}
)

// SeverityRank orders severities.
func SeverityRank(s string) int {
	for i, v := range Severities {
		if v == s {
			return i
		}
	}
	return -1
}

// Provenance records where an item came from.
type Provenance struct {
	SourceID       string         `json:"sourceId"`
	ConnectionID   string         `json:"connectionId"`
	Collector      string         `json:"collector"`
	Method         string         `json:"method"` // fixture | http | git
	FetchedAt      time.Time      `json:"fetchedAt"`
	Classification Classification `json:"classification"`
	Simulated      bool           `json:"simulated"`
	ContentDigest  string         `json:"contentDigest"`
}

// Item is a normalised observation.
type Item struct {
	ID         string     `json:"id"`
	SourceID   string     `json:"sourceId"`
	Kind       string     `json:"kind"`
	Title      string     `json:"title"`
	Summary    string     `json:"summary,omitempty"`
	Status     string     `json:"status,omitempty"`
	Severity   string     `json:"severity,omitempty"`
	Author     string     `json:"author,omitempty"`
	Repo       string     `json:"repo,omitempty"`
	Number     int        `json:"number,omitempty"`
	Ref        string     `json:"ref,omitempty"`
	URL        string     `json:"url,omitempty"`
	Metric     *float64   `json:"metric,omitempty"`
	UpdatedAt  time.Time  `json:"updatedAt"`
	Provenance Provenance `json:"provenance"`
}

// Normalise sanitises untrusted fields, drops disallowed links and sets the digest.
func (it *Item) Normalise(d Descriptor) {
	it.SourceID = d.ID
	it.ID = schema.Sanitize(it.ID, 128)
	it.Title = schema.Sanitize(it.Title, 300)
	it.Summary = schema.Sanitize(it.Summary, 2000)
	it.Author = schema.Sanitize(it.Author, 100)
	it.Repo = schema.Sanitize(it.Repo, 140)
	it.Ref = schema.Sanitize(it.Ref, 80)
	if !contains(ItemKinds, it.Kind) {
		it.Kind = "post"
	}
	if it.Status != "" && !contains(ItemStatuses, it.Status) {
		it.Status = ""
	}
	if it.Severity != "" && SeverityRank(it.Severity) < 0 {
		it.Severity = ""
	}
	if !SafeLink(it.URL, d.LinkOrigins) {
		it.URL = ""
	}
	it.Provenance.SourceID = d.ID
	it.Provenance.ConnectionID = d.ConnectionID
	it.Provenance.Classification = d.Classification
	it.Provenance.Simulated = d.Simulated
	it.Provenance.ContentDigest = it.Digest()
}

// Digest is a stable hash of the item's content fields (excluding provenance timestamps).
func (it *Item) Digest() string {
	h := sha256.New()
	for _, s := range []string{it.ID, it.Kind, it.Title, it.Summary, it.Status, it.Severity, it.Author, it.Repo, it.Ref, it.URL} {
		h.Write([]byte(s))
		h.Write([]byte{0})
	}
	if it.Metric != nil {
		h.Write([]byte{byte(int64(*it.Metric * 1000))})
	}
	return hex.EncodeToString(h.Sum(nil))[:32]
}

// SafeLink permits only https URLs without credentials whose origin is registered.
func SafeLink(raw string, origins []string) bool {
	if raw == "" || len(raw) > 2048 {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Host == "" {
		return false
	}
	origin := "https://" + strings.ToLower(u.Host)
	for _, o := range origins {
		if origin == o {
			return true
		}
	}
	return false
}

// Freshness is the operator-visible state of a source.
type Freshness string

const (
	Live     Freshness = "live"
	Cached   Freshness = "cached"
	Stale    Freshness = "stale"
	Errored  Freshness = "error"
	Disabled Freshness = "disabled"
	Pending  Freshness = "pending"
)

// State is the collection state of a source.
type State struct {
	SourceID    string    `json:"sourceId"`
	Freshness   Freshness `json:"freshness"`
	Simulated   bool      `json:"simulated"`
	LastSuccess time.Time `json:"lastSuccess,omitzero"`
	LastAttempt time.Time `json:"lastAttempt,omitzero"`
	NextDue     time.Time `json:"nextDue,omitzero"`
	Error       string    `json:"error,omitempty"`
	ItemCount   int       `json:"itemCount"`
	Refreshes   int64     `json:"refreshes"`
}

func contains(set []string, s string) bool {
	for _, v := range set {
		if v == s {
			return true
		}
	}
	return false
}
