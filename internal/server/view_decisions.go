package server

import (
	"errors"
	"net/http"

	"github.com/ctrlaltdek/ctrlaltdek/internal/app"
	"github.com/ctrlaltdek/ctrlaltdek/internal/broker"
	"github.com/ctrlaltdek/ctrlaltdek/internal/schema"
)

func (s *Server) viewProposals(w http.ResponseWriter, r *http.Request) error {
	writeJSON(w, http.StatusOK, s.app.LiveViewDecisions())
	return nil
}

// Only a durably confirmed broker completion returns a view. A lost or failed
// decision is never represented as success or made retryable by this API.
func (s *Server) decideViewProposal(w http.ResponseWriter, r *http.Request) error {
	var body struct {
		Digest  string `json:"digest"`
		Approve *bool  `json:"approve"`
	}
	if err := decode(r, &body); err != nil {
		return err
	}
	if err := schema.Ident("id", r.PathValue("id")); err != nil {
		return err
	}
	if err := schema.Text("digest", body.Digest, 64, 64); err != nil {
		return err
	}
	if body.Approve == nil {
		return schema.Errf("approve", "explicit approval or rejection required")
	}
	result, err := s.app.DecideLiveView(r.Context(), broker.ViewPatchDecision{
		ProposalID: r.PathValue("id"), Digest: body.Digest, Approve: *body.Approve,
	})
	if errors.Is(err, app.ErrLiveViewUnavailable) {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"error": err.Error(), "outcome": "unavailable", "retryable": false,
		})
		return nil
	}
	if !*body.Approve && errors.Is(err, broker.ErrChoice) {
		writeJSON(w, http.StatusOK, map[string]any{"outcome": "rejected", "retryable": false})
		return nil
	}
	if err != nil || result == nil {
		writeJSON(w, http.StatusConflict, map[string]any{
			"error":   "View decision not confirmed. Do not retry or infer success from later view updates.",
			"outcome": "unconfirmed", "retryable": false,
		})
		return nil
	}
	writeJSON(w, http.StatusOK, map[string]any{"outcome": "applied", "view": result, "retryable": false})
	return nil
}
