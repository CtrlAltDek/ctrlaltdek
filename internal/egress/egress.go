// Package egress records which broker component opened each outbound TCP
// connection, so a socket capture can be attributed per connection. It records
// only host:port and the connected peer address; never paths, queries,
// headers, credentials or payloads. It observes and does not authorize.
package egress

import (
	"log/slog"
	"net"
	"sync/atomic"
)

const (
	SourceRead        = "source_read"
	ProviderCall      = "provider_call"
	ModelInference    = "model_inference"
	ModelInferenceVia = "model_inference_proxy"
)

type Event struct {
	Purpose     string
	Destination string
	Remote      string
}

var observer atomic.Pointer[func(Event)]

// SetObserver replaces default logging, mainly for tests. It returns a restore
// function.
func SetObserver(f func(Event)) func() {
	prev := observer.Swap(&f)
	return func() { observer.Store(prev) }
}

// Record reports a successfully connected outbound connection.
func Record(purpose, destination string, remote net.Addr) {
	e := Event{Purpose: purpose, Destination: destination}
	if remote != nil {
		e.Remote = remote.String()
	}
	if f := observer.Load(); f != nil && *f != nil {
		(*f)(e)
		return
	}
	slog.Info("egress", "purpose", e.Purpose, "destination", e.Destination, "remote", e.Remote)
}
