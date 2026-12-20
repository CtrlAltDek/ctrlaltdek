package server

import (
	"context"
	"net/http"
	"strings"

	"github.com/ctrlaltdek/ctrlaltdek/internal/broker"
	"github.com/ctrlaltdek/ctrlaltdek/internal/profile"
	"github.com/ctrlaltdek/ctrlaltdek/internal/schema"
)

type copilotAutoRequest struct {
	Prompt    string `json:"prompt"`
	Workspace string `json:"workspace"`
	ViewID    string `json:"viewId"`
	Revision  int64  `json:"revision"`
}

type copilotAutoResult struct {
	Message  string                    `json:"message"`
	Proposal *broker.ViewPatchProposal `json:"proposal"`
}

func (s *Server) copilotAutoAvailability(w http.ResponseWriter, r *http.Request) error {
	writeJSON(w, http.StatusOK, s.apex.availability(s.app))
	return nil
}

type copilotAutoAvailability struct {
	Available bool   `json:"available"`
	Reason    string `json:"reason,omitempty"`
}

func (s *Server) copilotAuto(w http.ResponseWriter, r *http.Request) error {
	return s.handleCopilotAuto(w, r, func(ctx context.Context, req copilotAutoRequest) (copilotAutoResult, error) {
		return s.apex.run(ctx, s.app, req)
	})
}

func (s *Server) handleCopilotAuto(w http.ResponseWriter, r *http.Request, run func(context.Context, copilotAutoRequest) (copilotAutoResult, error)) error {
	var req copilotAutoRequest
	if err := decode(r, &req); err != nil {
		return err
	}
	if err := schema.MultilineText("prompt", req.Prompt, 1, 1000); err != nil {
		return err
	}
	if strings.TrimSpace(req.Prompt) == "" {
		return schema.Errf("prompt", "must not be blank")
	}
	if err := schema.Ident("workspace", req.Workspace); err != nil {
		return err
	}
	if err := schema.Ident("viewId", req.ViewID); err != nil {
		return err
	}
	if req.Revision <= 0 {
		return schema.Errf("revision", "must be a positive integer")
	}
	if s.app == nil || s.app.Profile.Mode != profile.Live {
		writeErr(w, http.StatusServiceUnavailable, "Copilot Auto request unavailable or not confirmed; do not retry automatically")
		return nil
	}
	result, err := run(r.Context(), req)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "Copilot Auto request unavailable or not confirmed; do not retry automatically")
		return nil
	}
	writeJSON(w, http.StatusOK, result)
	return nil
}
