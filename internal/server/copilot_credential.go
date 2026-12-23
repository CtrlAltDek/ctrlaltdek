package server

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/ctrlaltdek/ctrlaltdek/internal/copilotauth"
	"github.com/ctrlaltdek/ctrlaltdek/internal/profile"
)

// CopilotCredentials is trusted process-local authority, not view data.
type CopilotCredentials interface {
	Provision(context.Context, []byte, bool) error
	AcknowledgeRevocation(context.Context, bool) error
}

func (s *Server) credentialSetupAvailable(r *http.Request) bool {
	return s.credentials != nil && s.tlsOnly && r.TLS != nil && s.app != nil &&
		s.app.Profile.Mode == profile.Live && s.app.Profile.Persistent
}

func (s *Server) copilotCredentialAvailability(w http.ResponseWriter, r *http.Request) error {
	writeJSON(w, http.StatusOK, map[string]bool{"available": s.credentialSetupAvailable(r)})
	return nil
}

func (s *Server) copilotCredentialProvision(w http.ResponseWriter, r *http.Request) error {
	if !s.credentialSetupAvailable(r) {
		writeErr(w, http.StatusServiceUnavailable, "Copilot credential setup is unavailable")
		return nil
	}
	var body struct {
		Token    string `json:"token"`
		Accepted bool   `json:"accepted"`
	}
	if err := decode(r, &body); err != nil {
		writeErr(w, http.StatusUnprocessableEntity, "invalid credential request")
		return nil
	}
	if len(body.Token) > 8192 || !strings.HasPrefix(body.Token, "github_pat_") || !body.Accepted {
		writeErr(w, http.StatusUnprocessableEntity, "invalid credential request")
		return nil
	}
	token := []byte(body.Token)
	body.Token = ""
	defer clear(token)
	if err := s.credentials.Provision(r.Context(), token, body.Accepted); err != nil {
		if errors.Is(err, copilotauth.ErrTokenExpiry) {
			writeErr(w, http.StatusUnprocessableEntity, "GitHub did not report a usable expiration. Use a fine-grained token that expires more than one hour from now. No credential was saved.")
			return nil
		}
		var failure *copilotauth.ProvisionError
		if errors.As(err, &failure) {
			if failure.Stage == copilotauth.ProvisionCustody && errors.Is(err, copilotauth.ErrState) {
				writeErr(w, http.StatusConflict, "An existing or unresolved credential prevents replacement. Revoke the previous token at GitHub and acknowledge its revocation before retrying.")
				return nil
			}
			steps := map[copilotauth.ProvisionStage]string{
				copilotauth.ProvisionRoute:     "GitHub connection setup",
				copilotauth.ProvisionIdentity:  "GitHub identity verification",
				copilotauth.ProvisionSelection: "account selection",
				copilotauth.ProvisionCustody:   "credential custody",
				copilotauth.ProvisionAcquire:   "credential acquisition",
				copilotauth.ProvisionAudit:     "audit recording",
			}
			if step, ok := steps[failure.Stage]; ok {
				writeErr(w, http.StatusServiceUnavailable, "Credential setup failed or is unconfirmed at "+step+". Revoke the token at GitHub before retrying.")
				return nil
			}
		}
		writeErr(w, http.StatusServiceUnavailable, "Credential setup failed or is unconfirmed. Revoke the token at GitHub before retrying.")
		return nil
	}
	writeJSON(w, http.StatusOK, map[string]bool{"stored": true})
	return nil
}

func (s *Server) copilotCredentialRevoked(w http.ResponseWriter, r *http.Request) error {
	if !s.credentialSetupAvailable(r) {
		writeErr(w, http.StatusServiceUnavailable, "Copilot credential setup is unavailable")
		return nil
	}
	var body struct {
		Confirmed bool `json:"confirmed"`
	}
	if err := decode(r, &body); err != nil || !body.Confirmed {
		writeErr(w, http.StatusUnprocessableEntity, "confirm that the credential was revoked at GitHub")
		return nil
	}
	if err := s.credentials.AcknowledgeRevocation(r.Context(), body.Confirmed); err != nil {
		writeErr(w, http.StatusServiceUnavailable, "Credential revocation acknowledgment failed")
		return nil
	}
	writeJSON(w, http.StatusOK, map[string]bool{"acknowledged": true})
	return nil
}
