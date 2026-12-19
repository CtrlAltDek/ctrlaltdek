package adapter

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/ctrlaltdek/ctrlaltdek/internal/adapterprotocol"
	copilot "github.com/microsoft/copilot-sdk/go/v2"
)

// TurnSession is satisfied by the pinned SDK session. The caller must own
// the isolated session and terminate its process tree after this one turn.
type TurnSession interface {
	SendAndWait(context.Context, copilot.MessageOptions) (*copilot.SessionEvent, error)
	Abort(context.Context) error
}

var _ TurnSession = (*copilot.Session)(nil)

type eventSession interface {
	On(copilot.SessionEventHandler) func()
}

type usageObservation struct {
	mu       sync.Mutex
	count    int
	model    string
	provider string
	input    *int64
	output   *int64
}

func (u *usageObservation) observe(event copilot.SessionEvent) {
	if (event.AgentID != nil && *event.AgentID != "") || (event.Checkpoint != nil && *event.Checkpoint) {
		return
	}
	data, ok := event.Data.(*copilot.AssistantUsageData)
	if !ok || data == nil {
		return
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.count >= 2 {
		return
	}
	u.count++
	if u.count != 1 {
		return
	}
	u.model = data.Model
	if data.ResponseModel != nil && *data.ResponseModel != "" {
		u.model = *data.ResponseModel
	}
	if u.model == "auto" {
		u.model = ""
	}
	if data.Provider != nil {
		u.provider = data.Provider.ID
	}
	if data.InputTokens != nil && data.OutputTokens != nil {
		input, output := *data.InputTokens, *data.OutputTokens
		u.input, u.output = &input, &output
	}
}

func (u *usageObservation) apply(response *adapterprotocol.Response) {
	u.mu.Lock()
	defer u.mu.Unlock()
	// Multiple usage events can represent retries or multiple model calls.
	// Do not invent a single attribution or total for an ambiguous turn.
	if u.count != 1 {
		return
	}
	if u.model != "" || u.provider != "" {
		response.Attribution = &adapterprotocol.Attribution{ResolvedModel: u.model, ReportedProviderID: u.provider}
	}
	if u.input != nil && u.output != nil {
		response.Usage = &adapterprotocol.Usage{InputTokens: *u.input, OutputTokens: *u.output}
	}
}

// ExecuteTurn runs a single approved Auto request against an existing session.
// The trusted caller must ensure the session actually uses Auto: this function
// cannot inspect its configuration. It does not authorize transfers, start a
// runtime, enforce isolation, manage credentials, or validate the result
// against the broker's application schema. It must not be wired to live
// traffic before those independent controls are implemented and verified.
func ExecuteTurn(ctx context.Context, session TurnSession, req adapterprotocol.Request) (adapterprotocol.Response, error) {
	if session == nil {
		return adapterprotocol.Response{}, errors.New("provider session unavailable")
	}
	if err := adapterprotocol.ValidateRequest(req, time.Now()); err != nil {
		return adapterprotocol.Response{}, errors.New("provider request rejected")
	}
	response := adapterprotocol.Response{
		Version: adapterprotocol.Version, RequestID: req.RequestID, ProfileID: req.ProfileID,
		ProcessorID: req.ProcessorID, CredentialGeneration: req.CredentialGeneration,
	}
	if req.ModelPolicy != adapterprotocol.ModelAuto {
		response.Outcome, response.ErrorCode = adapterprotocol.OutcomeFailed, "denied"
		return response, nil
	}
	if ctx.Err() != nil {
		response.Outcome, response.ErrorCode = adapterprotocol.OutcomeFailed, "cancelled"
		return response, nil
	}

	turnCtx, cancel := context.WithDeadline(ctx, time.UnixMilli(req.DeadlineUnixMS))
	defer cancel()
	var observation usageObservation
	if subscriber, ok := session.(eventSession); ok {
		unsubscribe := subscriber.On(observation.observe)
		if unsubscribe != nil {
			defer unsubscribe()
		}
	}
	event, err := session.SendAndWait(turnCtx, copilot.MessageOptions{Prompt: req.PayloadJSON})
	if err != nil || turnCtx.Err() != nil {
		abortCtx, abortCancel := context.WithTimeout(context.Background(), 2*time.Second)
		abortErr := session.Abort(abortCtx)
		abortCancel()
		response.Outcome = adapterprotocol.OutcomeUnknown
		if abortErr != nil {
			return response, errors.New("provider outcome unknown; abort not confirmed")
		}
		return response, nil
	}
	if event == nil || (event.AgentID != nil && *event.AgentID != "") {
		response.Outcome, response.ErrorCode = adapterprotocol.OutcomeFailed, "invalid_response"
		return response, nil
	}
	message, ok := event.Data.(*copilot.AssistantMessageData)
	if !ok || message == nil || len(message.ToolRequests) != 0 ||
		len(message.Content) == 0 || len(message.Content) > req.MaxOutputBytes ||
		!utf8.ValidString(message.Content) || !json.Valid([]byte(message.Content)) {
		response.Outcome, response.ErrorCode = adapterprotocol.OutcomeFailed, "invalid_response"
		return response, nil
	}
	response.Outcome, response.ResultJSON = adapterprotocol.OutcomeCompleted, message.Content
	observation.apply(&response)
	if err := adapterprotocol.ValidateResponse(req, response); err != nil {
		// In particular, never return a result that arrived after its deadline.
		response.Outcome, response.ResultJSON = adapterprotocol.OutcomeUnknown, ""
		response.Attribution, response.Usage = nil, nil
	}
	return response, nil
}
