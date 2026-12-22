package app

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"net/url"
	"slices"

	"github.com/ctrlaltdek/ctrlaltdek/internal/broker"
	"github.com/ctrlaltdek/ctrlaltdek/internal/connector/httpsrc"
	"github.com/ctrlaltdek/ctrlaltdek/internal/netguard"
	"github.com/ctrlaltdek/ctrlaltdek/internal/profile"
	"github.com/ctrlaltdek/ctrlaltdek/internal/schema"
)

func validateBrowserHTTPSource(e httpsrc.Endpoint) error {
	cfg := httpsrc.Config{Version: httpsrc.ConfigVersion, Sources: []httpsrc.Endpoint{e}}
	if err := cfg.Validate(); err != nil {
		return err
	}
	u, err := url.Parse(e.URL)
	if err != nil || u.RawQuery != "" || u.ForceQuery {
		return schema.Errf("url", "browser-registered URLs must not contain a query string or credentials")
	}
	if e.Classification != "public" {
		return schema.Errf("classification", "browser-registered sources must be public")
	}
	if addr, err := netip.ParseAddr(u.Hostname()); err == nil && !netguard.PublicAddr(addr.Unmap()) {
		return schema.Errf("url", "destination address must be publicly routable")
	}
	return nil
}

func (a *App) loadHTTPSources() error {
	raws, err := a.Store.LoadPolicy("http-source")
	if err != nil {
		return err
	}
	tombs, err := a.Store.LoadPolicy("http-source-removed")
	if err != nil {
		return err
	}
	evidence := make(map[string]string)
	removalEvidence := make(map[string]string)
	for _, r := range a.Audit.List(math.MaxInt) {
		switch r.Kind {
		case "admin.http-source":
			if r.Registration == "" || evidence[r.Registration] != "" {
				return errors.New("duplicate HTTP source registration evidence")
			}
			evidence[r.Registration] = r.PayloadDigest
		case "admin.http-source-removed":
			if r.Registration == "" || removalEvidence[r.Registration] != "" {
				return errors.New("duplicate HTTP source removal evidence")
			}
			removalEvidence[r.Registration] = r.PayloadDigest
		}
	}
	removed := make(map[string]string, len(tombs))
	for _, raw := range tombs {
		var t struct {
			ID            string `json:"id"`
			PayloadDigest string `json:"payloadDigest"`
		}
		if err := schema.UnmarshalStrict(raw, schema.DefaultLimits, &t); err != nil {
			return err
		}
		if t.ID == "" || removalEvidence[t.ID] != t.PayloadDigest || removed[t.ID] != "" {
			return errors.New("HTTP source removal lacks matching audit evidence")
		}
		removed[t.ID] = t.PayloadDigest
		delete(removalEvidence, t.ID)
	}
	if len(removalEvidence) != 0 {
		return errors.New("HTTP source removal evidence lacks matching record")
	}
	a.browserSources = make(map[string]httpsrc.Endpoint)
	a.removedSources = make(map[string]bool, len(removed))
	cfg := &httpsrc.Config{Version: httpsrc.ConfigVersion}
	if a.Cfg.HTTPSources != nil {
		cfg.Sources = append(cfg.Sources, a.Cfg.HTTPSources.Sources...)
	}
	for _, raw := range raws {
		var e httpsrc.Endpoint
		if err := schema.UnmarshalStrict(raw, schema.DefaultLimits, &e); err != nil {
			return err
		}
		if err := validateBrowserHTTPSource(e); err != nil {
			return err
		}
		digest := sha256.Sum256(raw)
		if evidence[e.ID] != hex.EncodeToString(digest[:]) {
			return errors.New("HTTP source registration lacks matching audit evidence")
		}
		delete(evidence, e.ID)
		if d, gone := removed[e.ID]; gone {
			if d != hex.EncodeToString(digest[:]) {
				return errors.New("HTTP source removal does not match its registration")
			}
			a.removedSources[e.ID] = true
			delete(removed, e.ID)
			continue
		}
		a.browserSources[e.ID] = e
		cfg.Sources = append(cfg.Sources, e)
	}
	if len(removed) != 0 {
		return errors.New("HTTP source removal lacks a registration")
	}
	if len(evidence) != 0 {
		return errors.New("HTTP source registration evidence lacks matching source")
	}
	if err := cfg.Validate(); err != nil {
		return err
	}
	a.Cfg.HTTPSources = cfg
	return nil
}

// AddHTTPSource approves and starts a credential-free, read-only source.
func (a *App) AddHTTPSource(e httpsrc.Endpoint) error {
	if a.Profile.Mode != profile.Live {
		return broker.ErrReadOnly
	}
	if err := validateBrowserHTTPSource(e); err != nil {
		return err
	}
	a.sourceMu.Lock()
	defer a.sourceMu.Unlock()
	if len(a.Cfg.HTTPSources.Sources) >= httpsrc.MaxSources {
		return schema.Errf("sources", "at most %d sources", httpsrc.MaxSources)
	}
	if a.removedSources[e.ID] {
		return schema.Errf("id", "source ID was removed and cannot be reused; choose a new ID")
	}
	if _, exists := a.Sched.Descriptor(e.ID); exists {
		return schema.Errf("id", "source already registered")
	}
	max := int64(e.MaxBytes)
	if max == 0 {
		max = httpsrc.DefaultMaxBody
	}
	client, err := netguard.New(netguard.Policy{AllowedHosts: []string{e.Host()}, MaxBytes: max})
	if err != nil {
		if errors.Is(err, netguard.ErrProxyConfigured) {
			return schema.Errf("url", "HTTP sources cannot run while a proxy is configured")
		}
		return fmt.Errorf("HTTP source unavailable: %w", err)
	}
	if err := a.Broker.RegisterHTTPSource(e); err != nil {
		return err
	}
	a.Cfg.HTTPSources.Sources = append(a.Cfg.HTTPSources.Sources, e)
	if a.browserSources == nil {
		a.browserSources = make(map[string]httpsrc.Endpoint)
	}
	a.browserSources[e.ID] = e
	a.Sched.Register(e.Descriptor(), httpsrc.Collector(e, client))
	a.Hub.Publish("resync", struct{}{})
	return nil
}

// ErrSourceNotRemovable reports a source that was not registered in the
// browser, such as one fixed in the operator's configuration file.
var ErrSourceNotRemovable = errors.New("only a browser-registered source can be removed")

// ErrSourceReferenced reports a view column that still reads the source.
var ErrSourceReferenced = errors.New("a view column still reads this source; remove it from the view first")

// RemoveHTTPSource retires a browser-registered source. It is refused while a
// view column reads the source, so no view is changed implicitly. The
// registration and removal evidence stays in the audit chain and the ID is not
// reusable.
func (a *App) RemoveHTTPSource(id string) error {
	if a.Profile.Mode != profile.Live {
		return broker.ErrReadOnly
	}
	a.sourceMu.Lock()
	defer a.sourceMu.Unlock()
	e, ok := a.browserSources[id]
	if !ok {
		return ErrSourceNotRemovable
	}
	for _, ws := range LiveWorkspaces {
		views, _, err := a.Views.List(ws)
		if err != nil {
			return err
		}
		for _, v := range views {
			for _, c := range v.Columns {
				if slices.Contains(c.SourceIDs, id) {
					return ErrSourceReferenced
				}
			}
		}
	}
	if err := a.Broker.RemoveHTTPSource(e); err != nil {
		return err
	}
	delete(a.browserSources, id)
	if a.removedSources == nil {
		a.removedSources = make(map[string]bool)
	}
	a.removedSources[id] = true
	kept := a.Cfg.HTTPSources.Sources[:0]
	for _, s := range a.Cfg.HTTPSources.Sources {
		if s.ID != id {
			kept = append(kept, s)
		}
	}
	a.Cfg.HTTPSources.Sources = kept
	a.Sched.Unregister(id)
	_ = a.Store.DeleteObservations(id)
	a.Hub.Publish("resync", struct{}{})
	return nil
}
