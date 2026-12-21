// Package httpsrc implements the generic read-only HTTP/API connector. Endpoints,
// formats and field mappings come only from operator configuration or the
// authenticated operator control plane; views, prompts and agents cannot supply
// URLs, methods or mappings. Requests are
// always GET through netguard (allowlisted host, HTTPS, public addresses only,
// same-origin redirects, size and time limits).
package httpsrc

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/netguard"
	"github.com/ctrlaltdek/ctrlaltdek/internal/schema"
	"github.com/ctrlaltdek/ctrlaltdek/internal/source"
)

// ConfigVersion is the supported configuration version.
const ConfigVersion = 1

// Limits.
const (
	MaxSources     = 32
	MaxItems       = 200
	MinInterval    = 60
	DefaultMaxBody = 1 << 20
	MaxBody        = 4 << 20
)

// Config is the operator-owned source registry.
type Config struct {
	Version int        `json:"version"`
	Sources []Endpoint `json:"sources"`
}

// Endpoint is one registered read-only endpoint. There is deliberately no method,
// header or body field: requests are fixed GETs without credentials.
type Endpoint struct {
	ID              string            `json:"id"`
	Title           string            `json:"title"`
	Kind            string            `json:"kind"`
	Format          string            `json:"format"`
	URL             string            `json:"url"`
	IntervalSeconds int               `json:"intervalSeconds"`
	Classification  string            `json:"classification"`
	ItemKind        string            `json:"itemKind"`
	MaxBytes        int               `json:"maxBytes,omitempty"`
	ItemsPath       string            `json:"itemsPath,omitempty"`
	Fields          Fields            `json:"fields,omitempty"`
	StatusMap       map[string]string `json:"statusMap,omitempty"`
	LinkOrigins     []string          `json:"linkOrigins,omitempty"`
}

// Fields maps item fields to dotted JSON paths (json format only).
type Fields struct {
	ID        string `json:"id,omitempty"`
	Title     string `json:"title,omitempty"`
	Summary   string `json:"summary,omitempty"`
	Status    string `json:"status,omitempty"`
	Severity  string `json:"severity,omitempty"`
	Author    string `json:"author,omitempty"`
	URL       string `json:"url,omitempty"`
	UpdatedAt string `json:"updatedAt,omitempty"`
	Metric    string `json:"metric,omitempty"`
}

var (
	kinds   = []string{string(source.KindHTTP), string(source.KindFeed), string(source.KindStatus), string(source.KindAdvisory)}
	formats = []string{"json", "rss", "atom"}
	classes = []string{string(source.Public), string(source.Internal), string(source.Restricted)}
)

// Load reads and validates a configuration file.
func Load(path string) (*Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var c Config
	if err := schema.DecodeStrict(f, schema.DefaultLimits, &c); err != nil {
		return nil, err
	}
	return &c, c.Validate()
}

func validPath(field, p string) error {
	if p == "" {
		return nil
	}
	if len(p) > 128 {
		return schema.Errf(field, "path too long")
	}
	for _, seg := range strings.Split(p, ".") {
		if seg == "" {
			return schema.Errf(field, "empty path segment")
		}
		for _, r := range seg {
			if !(r == '_' || r == '-' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9') {
				return schema.Errf(field, "invalid character %q", r)
			}
		}
	}
	return nil
}

// Validate checks the whole configuration.
func (c *Config) Validate() error {
	if c.Version != ConfigVersion {
		return schema.Errf("version", "unsupported version %d", c.Version)
	}
	if len(c.Sources) > MaxSources {
		return schema.Errf("sources", "at most %d sources", MaxSources)
	}
	seen := map[string]bool{}
	for i := range c.Sources {
		e := &c.Sources[i]
		p := fmt.Sprintf("sources[%d]", i)
		if err := schema.Ident(p+".id", e.ID); err != nil {
			return err
		}
		if seen[e.ID] {
			return schema.Errf(p+".id", "duplicate id")
		}
		seen[e.ID] = true
		if err := schema.Text(p+".title", e.Title, 1, 64); err != nil {
			return err
		}
		for _, chk := range []error{
			schema.OneOf(p+".kind", e.Kind, kinds...),
			schema.OneOf(p+".format", e.Format, formats...),
			schema.OneOf(p+".classification", e.Classification, classes...),
			schema.OneOf(p+".itemKind", e.ItemKind, source.ItemKinds...),
		} {
			if chk != nil {
				return chk
			}
		}
		u, err := url.Parse(e.URL)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" || len(e.URL) > 2048 {
			return schema.Errf(p+".url", "must be an absolute https URL without credentials or fragment")
		}
		if e.IntervalSeconds < MinInterval || e.IntervalSeconds > 86400 {
			return schema.Errf(p+".intervalSeconds", "must be %d-86400", MinInterval)
		}
		if e.MaxBytes < 0 || e.MaxBytes > MaxBody {
			return schema.Errf(p+".maxBytes", "must be 0-%d", MaxBody)
		}
		if e.Format != "json" && (e.ItemsPath != "" || e.Fields != (Fields{})) {
			return schema.Errf(p, "itemsPath and fields apply to json only")
		}
		if e.Format == "json" && (e.Fields.ID == "" || e.Fields.Title == "") {
			return schema.Errf(p+".fields", "json sources must map id and title")
		}
		for name, v := range map[string]string{"itemsPath": e.ItemsPath, "fields.id": e.Fields.ID, "fields.title": e.Fields.Title, "fields.summary": e.Fields.Summary,
			"fields.status": e.Fields.Status, "fields.severity": e.Fields.Severity, "fields.author": e.Fields.Author, "fields.url": e.Fields.URL,
			"fields.updatedAt": e.Fields.UpdatedAt, "fields.metric": e.Fields.Metric} {
			if err := validPath(p+"."+name, v); err != nil {
				return err
			}
		}
		for k, v := range e.StatusMap {
			if err := schema.Text(p+".statusMap", k, 1, 64); err != nil {
				return err
			}
			if err := schema.OneOf(p+".statusMap", v, source.ItemStatuses...); err != nil {
				return err
			}
		}
		for _, o := range e.LinkOrigins {
			lu, err := url.Parse(o)
			if err != nil || lu.Scheme != "https" || lu.Host == "" || lu.Path != "" || o != "https://"+strings.ToLower(lu.Host) {
				return schema.Errf(p+".linkOrigins", "must be https origins such as https://example.com")
			}
		}
	}
	return nil
}

// Host returns the endpoint's host[:port] for allowlists and the egress manifest.
func (e *Endpoint) Host() string {
	u, _ := url.Parse(e.URL)
	return strings.ToLower(u.Host)
}

// Descriptor returns the source descriptor for this endpoint. Live sources are not simulated.
func (e *Endpoint) Descriptor() source.Descriptor {
	return source.Descriptor{ID: e.ID, Title: e.Title, Kind: source.Kind(e.Kind), Provider: "http", ConnectionID: ConnectionID(e.ID),
		Classification: source.Classification(e.Classification), Interval: time.Duration(e.IntervalSeconds) * time.Second,
		IntervalSec: e.IntervalSeconds, Simulated: false, LinkOrigins: e.LinkOrigins}
}

// ConnectionID is the read-only connection that owns an endpoint.
func ConnectionID(sourceID string) string { return "http-" + sourceID }

// Collector returns the collect function for an endpoint using the guarded client.
func Collector(e Endpoint, c *netguard.Client) func(ctx context.Context) ([]source.Item, error) {
	accept := map[string]string{"json": "application/json", "rss": "application/rss+xml, application/xml;q=0.9", "atom": "application/atom+xml, application/xml;q=0.9"}[e.Format]
	return func(ctx context.Context) ([]source.Item, error) {
		body, _, err := c.Get(ctx, e.URL, accept)
		if err != nil {
			return nil, err
		}
		now := time.Now().UTC()
		var items []source.Item
		switch e.Format {
		case "json":
			items, err = parseJSON(e, body)
		default:
			items, err = parseFeed(e, body)
		}
		if err != nil {
			return nil, err
		}
		for i := range items {
			items[i].Provenance = source.Provenance{Collector: "http." + e.Format, Method: "http", FetchedAt: now}
			if items[i].UpdatedAt.IsZero() {
				items[i].UpdatedAt = now
			}
		}
		return items, nil
	}
}

func lookup(v any, path string) any {
	if path == "" {
		return nil
	}
	for _, seg := range strings.Split(path, ".") {
		switch t := v.(type) {
		case map[string]any:
			v = t[seg]
		case []any:
			i, err := strconv.Atoi(seg)
			if err != nil || i < 0 || i >= len(t) {
				return nil
			}
			v = t[i]
		default:
			return nil
		}
	}
	return v
}

func str(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case json.Number:
		return t.String()
	case bool:
		return strconv.FormatBool(t)
	}
	return ""
}

func parseTime(s string) time.Time {
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, time.RFC1123Z, time.RFC1123, "Mon, 2 Jan 2006 15:04:05 -0700", "2006-01-02"} {
		if t, err := time.Parse(layout, strings.TrimSpace(s)); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

func parseJSON(e Endpoint, body []byte) ([]source.Item, error) {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var root any
	if err := dec.Decode(&root); err != nil {
		return nil, fmt.Errorf("invalid JSON: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("invalid JSON: trailing data")
	}
	list := root
	if e.ItemsPath != "" {
		list = lookup(root, e.ItemsPath)
	}
	arr, ok := list.([]any)
	if !ok {
		return nil, fmt.Errorf("itemsPath %q is not an array", e.ItemsPath)
	}
	var out []source.Item
	for _, el := range arr {
		if len(out) >= MaxItems {
			break
		}
		id, title := str(lookup(el, e.Fields.ID)), str(lookup(el, e.Fields.Title))
		if id == "" || title == "" {
			continue
		}
		it := source.Item{ID: id, Kind: e.ItemKind, Title: title, Summary: str(lookup(el, e.Fields.Summary)),
			Severity: strings.ToLower(str(lookup(el, e.Fields.Severity))), Author: str(lookup(el, e.Fields.Author)),
			URL: str(lookup(el, e.Fields.URL)), UpdatedAt: parseTime(str(lookup(el, e.Fields.UpdatedAt)))}
		raw := str(lookup(el, e.Fields.Status))
		if m, ok := e.StatusMap[raw]; ok {
			it.Status = m
		} else {
			it.Status = raw
		}
		if n, ok := lookup(el, e.Fields.Metric).(json.Number); ok {
			if f, err := n.Float64(); err == nil {
				it.Metric = &f
			}
		}
		out = append(out, it)
	}
	return out, nil
}

type rssDoc struct {
	Items []struct {
		Title   string `xml:"title"`
		Link    string `xml:"link"`
		GUID    string `xml:"guid"`
		PubDate string `xml:"pubDate"`
		Desc    string `xml:"description"`
		Author  string `xml:"author"`
	} `xml:"channel>item"`
}

type atomDoc struct {
	Entries []struct {
		Title   string `xml:"title"`
		ID      string `xml:"id"`
		Updated string `xml:"updated"`
		Summary string `xml:"summary"`
		Links   []struct {
			Href string `xml:"href,attr"`
			Rel  string `xml:"rel,attr"`
		} `xml:"link"`
		Author struct {
			Name string `xml:"name"`
		} `xml:"author"`
	} `xml:"entry"`
}

func newXMLDecoder(body []byte) *xml.Decoder {
	d := xml.NewDecoder(bytes.NewReader(body))
	d.Strict = true
	// No DTD/entity expansion: encoding/xml does not fetch external entities and
	// rejects undefined entities in strict mode.
	d.Entity = map[string]string{}
	return d
}

func parseFeed(e Endpoint, body []byte) ([]source.Item, error) {
	var out []source.Item
	if e.Format == "rss" {
		var doc rssDoc
		if err := newXMLDecoder(body).Decode(&doc); err != nil {
			return nil, fmt.Errorf("invalid RSS: %w", err)
		}
		for _, it := range doc.Items {
			if len(out) >= MaxItems {
				break
			}
			id := it.GUID
			if id == "" {
				id = it.Link
			}
			if id == "" || it.Title == "" {
				continue
			}
			out = append(out, source.Item{ID: id, Kind: e.ItemKind, Title: it.Title, Summary: stripTags(it.Desc), Author: it.Author, URL: it.Link, UpdatedAt: parseTime(it.PubDate)})
		}
		return out, nil
	}
	var doc atomDoc
	if err := newXMLDecoder(body).Decode(&doc); err != nil {
		return nil, fmt.Errorf("invalid Atom: %w", err)
	}
	for _, en := range doc.Entries {
		if len(out) >= MaxItems {
			break
		}
		if en.ID == "" || en.Title == "" {
			continue
		}
		link := ""
		for _, l := range en.Links {
			if l.Rel == "" || l.Rel == "alternate" {
				link = l.Href
				break
			}
		}
		out = append(out, source.Item{ID: en.ID, Kind: e.ItemKind, Title: en.Title, Summary: stripTags(en.Summary), Author: en.Author.Name, URL: link, UpdatedAt: parseTime(en.Updated)})
	}
	return out, nil
}

// stripTags removes markup from feed descriptions. The result is still rendered
// as text only; this just avoids showing raw tags.
func stripTags(s string) string {
	var b strings.Builder
	depth := 0
	for _, r := range s {
		switch {
		case r == '<':
			depth++
		case r == '>' && depth > 0:
			depth--
		case depth == 0:
			b.WriteRune(r)
		}
	}
	return strings.Join(strings.Fields(b.String()), " ")
}
