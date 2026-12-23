package broker

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"

	"github.com/ctrlaltdek/ctrlaltdek/internal/audit"
	"github.com/ctrlaltdek/ctrlaltdek/internal/connector/httpsrc"
	"github.com/ctrlaltdek/ctrlaltdek/internal/schema"
)

// RegisterHTTPSource commits the operator's destination and its audit evidence
// before making the connection available to collectors.
func (b *Broker) RegisterHTTPSource(e httpsrc.Endpoint) error {
	if b.sim {
		return ErrReadOnly
	}
	cfg := httpsrc.Config{Version: httpsrc.ConfigVersion, Sources: []httpsrc.Endpoint{e}}
	if err := cfg.Validate(); err != nil {
		return err
	}
	raw, err := json.Marshal(e)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(raw)
	c := Connection{ID: httpsrc.ConnectionID(e.ID), Provider: "http", Title: e.Title + " (HTTP read)", Mode: ModeReadOnly,
		ReadOps: []string{"http.get"}, Egress: []string{e.Host()}}
	b.dispatch.Lock()
	b.mu.Lock()
	if b.conns[c.ID] != nil || b.versions[slot{"connection-mode", c.ID}] != ([sha256.Size]byte{}) {
		b.mu.Unlock()
		b.dispatch.Unlock()
		return schema.Errf("id", "connection already registered or has existing policy")
	}
	r := audit.Record{Kind: "admin.http-source", Actor: b.operator.Principal, Registration: e.ID,
		ConnectionID: c.ID, Destination: e.Host(), PayloadDigest: hex.EncodeToString(digest[:])}
	notify, err := b.commitLocked(r, write{slot{"http-source", e.ID}, e})
	if err == nil {
		b.conns[c.ID] = &c
		b.connIDs = append(b.connIDs, c.ID)
	}
	b.mu.Unlock()
	b.dispatch.Unlock()
	if err != nil {
		return err
	}
	notifyAudit(notify)
	b.hub.Publish("connections", b.Connections())
	return nil
}

type httpSourceRemoval struct {
	ID            string `json:"id"`
	PayloadDigest string `json:"payloadDigest"`
}

// ErrHTTPSourceInUse reports that a pending proposal still selects the source.
var ErrHTTPSourceInUse = errors.New("a pending view proposal still selects this source")

// RemoveHTTPSource retires a browser-registered source. The removal is an
// insert-only record committed with its audit evidence before the connection
// disappears; the registration record stays, and the ID is never reusable.
func (b *Broker) RemoveHTTPSource(e httpsrc.Endpoint) error {
	if b.sim {
		return ErrReadOnly
	}
	raw, err := json.Marshal(e)
	if err != nil {
		return err
	}
	digest := hex.EncodeToString(sha256Sum(raw))
	connID := httpsrc.ConnectionID(e.ID)
	b.dispatch.Lock()
	b.mu.Lock()
	if b.conns[connID] == nil {
		b.mu.Unlock()
		b.dispatch.Unlock()
		return schema.Errf("id", "source is not registered")
	}
	for _, p := range b.viewProposals {
		if p != nil && p.SelectedSourceID == e.ID && b.now().Before(p.ExpiresAt) {
			b.mu.Unlock()
			b.dispatch.Unlock()
			return ErrHTTPSourceInUse
		}
	}
	r := audit.Record{Kind: "admin.http-source-removed", Actor: b.operator.Principal, Registration: e.ID,
		ConnectionID: connID, Destination: e.Host(), PayloadDigest: digest}
	notify, err := b.commitLocked(r, write{slot{"http-source-removed", e.ID}, httpSourceRemoval{ID: e.ID, PayloadDigest: digest}})
	if err == nil {
		delete(b.conns, connID)
		for i, id := range b.connIDs {
			if id == connID {
				b.connIDs = append(b.connIDs[:i], b.connIDs[i+1:]...)
				break
			}
		}
	}
	b.mu.Unlock()
	b.dispatch.Unlock()
	if err != nil {
		return err
	}
	notifyAudit(notify)
	b.hub.Publish("connections", b.Connections())
	return nil
}

func sha256Sum(b []byte) []byte {
	d := sha256.Sum256(b)
	return d[:]
}
