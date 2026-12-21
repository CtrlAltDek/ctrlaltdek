package broker

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"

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
