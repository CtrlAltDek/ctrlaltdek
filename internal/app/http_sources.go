package app

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"net/url"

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
	evidence := make(map[string]string)
	for _, r := range a.Audit.List(math.MaxInt) {
		if r.Kind == "admin.http-source" {
			if r.Registration == "" || evidence[r.Registration] != "" {
				return errors.New("duplicate HTTP source registration evidence")
			}
			evidence[r.Registration] = r.PayloadDigest
		}
	}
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
		cfg.Sources = append(cfg.Sources, e)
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
	a.Sched.Register(e.Descriptor(), httpsrc.Collector(e, client))
	a.Hub.Publish("resync", struct{}{})
	return nil
}
