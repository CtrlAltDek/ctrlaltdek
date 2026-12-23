package server

import (
	"context"
	"errors"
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
	SourceID  string `json:"sourceId,omitempty"`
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
	Available     bool                `json:"available"`
	Reason        string              `json:"reason,omitempty"`
	Experimental  bool                `json:"experimental,omitempty"`
	PublicSources []broker.SourceInfo `json:"publicSources,omitempty"`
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
	if err := schema.MultilineText("prompt", req.Prompt, 1, broker.MaxCopilotPromptCharacters); err != nil {
		return err
	}
	if strings.TrimSpace(req.Prompt) == "" {
		return schema.Errf("prompt", "must not be blank")
	}
	if err := schema.Ident("workspace", req.Workspace); err != nil {
		return err
	}
	if req.ViewID != "" || req.Revision != 0 {
		if err := schema.Ident("viewId", req.ViewID); err != nil {
			return err
		}
		if req.Revision <= 0 {
			return schema.Errf("revision", "must be a positive integer")
		}
	}
	if req.SourceID != "" {
		if err := schema.Ident("sourceId", req.SourceID); err != nil {
			return err
		}
		if req.ViewID == "" || req.Revision <= 0 {
			return schema.Errf("sourceId", "requires a selected view revision")
		}
	}
	if s.app == nil || s.app.Profile.Mode != profile.Live {
		writeErr(w, http.StatusServiceUnavailable, "Copilot Auto request unavailable or not confirmed; do not retry automatically")
		return nil
	}
	if !s.copilotBusy.CompareAndSwap(false, true) {
		writeJSON(w, http.StatusConflict, map[string]string{
			"code": "request_in_progress", "error": "An inference request is already in progress; this request was not sent.",
		})
		return nil
	}
	defer s.copilotBusy.Store(false)
	usedBefore, boundBefore := s.app.Broker.ModelSubmissions()
	result, err := run(r.Context(), req)
	if err != nil {
		if errors.Is(err, broker.ErrSelectedQueryUnauthorized) {
			writeJSON(w, http.StatusForbidden, map[string]string{
				"code":  "selected_query_scope",
				"error": "Selected view filters are not authorized for model transfer; the request was not sent.",
			})
			return nil
		}
		if errors.Is(err, broker.ErrSelectedSourceUnauthorized) {
			writeJSON(w, http.StatusForbidden, map[string]string{
				"code":  "selected_source_scope",
				"error": "Selected view or source is outside the current authorized transfer scope; the request was not sent.",
			})
			return nil
		}
		s.log.Warn("copilot auto request not confirmed", "error", err.Error())
		// The broker commits the transfer record before any send, so an
		// unchanged recorded count proves nothing was released. Any other
		// state stays unconfirmed; the error text is never exposed.
		if usedAfter, boundAfter := s.app.Broker.ModelSubmissions(); boundBefore && boundAfter && usedAfter == usedBefore {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{
				"code":  "not_released",
				"error": "Copilot Auto request was refused before anything was sent; no model submission was recorded.",
			})
			return nil
		}
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{
			"code":  "outcome_unknown",
			"error": "Copilot Auto request unavailable or not confirmed; do not retry automatically",
		})
		return nil
	}
	writeJSON(w, http.StatusOK, result)
	return nil
}
