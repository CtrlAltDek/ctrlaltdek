package broker_test

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/adapterprotocol"
	"github.com/ctrlaltdek/ctrlaltdek/internal/agent"
	"github.com/ctrlaltdek/ctrlaltdek/internal/view"
)

type modelOutputSources struct{}

func (modelOutputSources) Known(id string) bool { return id == "allowed" }

func TestSyntheticAdapterOutputIsOnlyAViewProposal(t *testing.T) {
	cfg := adapterConfig()
	b := newLiveBroker(t, cfg)
	adapter, ok := b.CopilotAutoTransfer()
	if !ok {
		t.Fatal("configured transfer unavailable")
	}
	client, server := net.Pipe()
	done := make(chan error, 1)
	go func() {
		done <- adapterprotocol.ServeOne(t.Context(), server, func(_ context.Context, req adapterprotocol.Request) (adapterprotocol.Response, error) {
			resp := correlated(req)
			resp.ResultJSON = `{"message":"Proposed a title","patch":{"ops":[{"op":"setTitle","title":"Updated"}]}}`
			return resp, nil
		})
	}()
	response, err := adapter.Exchange(t.Context(), "Suggest a title.", client)
	if err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	views, err := view.NewService(&view.MemoryStore{}, modelOutputSources{}, []string{"personal"})
	if err != nil {
		t.Fatal(err)
	}
	base, err := views.Create("personal", "operator", &view.Input{
		ID: "selected", Title: "Original", Lifetime: "persistent",
		Columns: []view.Column{{ID: "news", Title: "News", Renderer: "feed", Width: "normal", SourceIDs: []string{"allowed"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, patch, err := agent.DecodeLiveOutput([]byte(response.ResultJSON), "personal", base, modelOutputSources{}, time.Now())
	if err != nil || patch == nil || patch.ViewID != base.ID || patch.BaseRevision != base.Revision {
		t.Fatalf("valid synthetic proposal rejected: %v", err)
	}
	current, err := views.Get("personal", "selected")
	if err != nil || current.Revision != base.Revision || current.Title != "Original" {
		t.Fatal("unapproved model response modified the view")
	}
	_, _, err = agent.DecodeLiveOutput([]byte(`{"message":"x","tools":[{"command":"whoami"}]}`), "personal", base, modelOutputSources{}, time.Now())
	if !errors.Is(err, agent.ErrLiveOutput) {
		t.Fatal("model-generated tool attempt was accepted")
	}
}
