// Package adapterprotocol defines the bounded, provider-neutral boundary
// between the trusted broker and an isolated model provider adapter.
package adapterprotocol

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"time"
	"unicode/utf8"

	"github.com/ctrlaltdek/ctrlaltdek/internal/schema"
)

const (
	Version          = 1
	MaxPayloadBytes  = 128 << 10
	MaxRequestBytes  = 1 << 20
	MaxResponseBytes = 200 << 10
	MaxResultBytes   = 32 << 10
	MaxDeadline      = 5 * time.Minute
)

var (
	ErrUnknownAutoProcessor = errors.New("auto routing to an unknown downstream processor is not authorized")
	ErrCorrelation          = errors.New("provider adapter response correlation mismatch")
)

type ModelPolicy string

const (
	ModelAuto  ModelPolicy = "auto"
	ModelFixed ModelPolicy = "fixed"
)

type UnknownProcessorPolicy string

const (
	DenyUnknownProcessor  UnknownProcessorPolicy = "deny"
	AllowUnknownProcessor UnknownProcessorPolicy = "allow"
)

type Outcome string

const (
	OutcomeCompleted Outcome = "completed"
	OutcomeFailed    Outcome = "failed"
	OutcomeUnknown   Outcome = "unknown"
)

// Request contains only the broker-approved projection and model policy.
// Authentication material, provider URLs, tools, grants and filesystem paths
// are deliberately absent.
type Request struct {
	Version                int                    `json:"version"`
	RequestID              string                 `json:"requestId"`
	ProfileID              string                 `json:"profileId"`
	ProcessorID            string                 `json:"processorId"`
	CredentialGeneration   string                 `json:"credentialGeneration"`
	DeadlineUnixMS         int64                  `json:"deadlineUnixMs"`
	ModelPolicy            ModelPolicy            `json:"modelPolicy"`
	ModelID                string                 `json:"modelId,omitempty"`
	UnknownProcessorPolicy UnknownProcessorPolicy `json:"unknownProcessorPolicy"`
	PayloadJSON            string                 `json:"payloadJson"`
	MaxOutputBytes         int                    `json:"maxOutputBytes"`
}

// Response contains provider output as an opaque JSON document for the broker
// to validate against its own result schema. ErrorCode is closed and carries
// no provider-supplied diagnostic text.
type Response struct {
	Version              int          `json:"version"`
	RequestID            string       `json:"requestId"`
	ProfileID            string       `json:"profileId"`
	ProcessorID          string       `json:"processorId"`
	CredentialGeneration string       `json:"credentialGeneration"`
	Outcome              Outcome      `json:"outcome"`
	ResultJSON           string       `json:"resultJson,omitempty"`
	ErrorCode            string       `json:"errorCode,omitempty"`
	Attribution          *Attribution `json:"attribution,omitempty"`
	Usage                *Usage       `json:"usage,omitempty"`
}

// Attribution is advisory post-transfer evidence, never authorization.
type Attribution struct {
	ResolvedModel       string `json:"resolvedModel,omitempty"`
	DownstreamProcessor string `json:"downstreamProcessor,omitempty"`
	// ReportedProviderID is the upstream's opaque provider identifier. It is
	// not evidence of which downstream processor received the request.
	ReportedProviderID string `json:"reportedProviderId,omitempty"`
}

type Usage struct {
	InputTokens  int64 `json:"inputTokens"`
	OutputTokens int64 `json:"outputTokens"`
}

var requestLimits = schema.Limits{MaxBytes: MaxRequestBytes, MaxDepth: 6, MaxTokens: 64}
var responseLimits = schema.Limits{MaxBytes: MaxResponseBytes, MaxDepth: 6, MaxTokens: 64}

// EncodeRequest validates and serializes a broker-to-adapter request.
func EncodeRequest(req Request, now time.Time) ([]byte, error) {
	if err := ValidateRequest(req, now); err != nil {
		return nil, err
	}
	data, err := json.Marshal(req)
	if err != nil {
		return nil, errors.New("encode provider adapter request")
	}
	if len(data) > MaxRequestBytes {
		return nil, schema.Errf("request", "exceeds %d bytes", MaxRequestBytes)
	}
	return data, nil
}

// DecodeRequest strictly decodes an untrusted adapter request frame.
func DecodeRequest(data []byte, now time.Time) (Request, error) {
	var req Request
	if err := schema.UnmarshalStrict(data, requestLimits, &req); err != nil {
		return Request{}, err
	}
	if err := ValidateRequest(req, now); err != nil {
		return Request{}, err
	}
	return req, nil
}

// EncodeResponse validates and serializes a correlated adapter response.
func EncodeResponse(req Request, resp Response) ([]byte, error) {
	if err := ValidateResponse(req, resp); err != nil {
		return nil, err
	}
	data, err := json.Marshal(resp)
	if err != nil {
		return nil, errors.New("encode provider adapter response")
	}
	if len(data) > MaxResponseBytes {
		return nil, schema.Errf("response", "exceeds %d bytes", MaxResponseBytes)
	}
	return data, nil
}

// DecodeResponse strictly decodes and validates an untrusted adapter response.
func DecodeResponse(data []byte, req Request) (Response, error) {
	var resp Response
	if err := schema.UnmarshalStrict(data, responseLimits, &resp); err != nil {
		return Response{}, err
	}
	if err := ValidateResponse(req, resp); err != nil {
		return Response{}, err
	}
	return resp, nil
}

func ValidateRequest(req Request, now time.Time) error {
	if err := validateRequestContract(req); err != nil {
		return err
	}
	deadline := time.UnixMilli(req.DeadlineUnixMS)
	if !deadline.After(now) || deadline.After(now.Add(MaxDeadline)) {
		return schema.Errf("deadlineUnixMs", "deadline must be in the next five minutes")
	}
	return nil
}

func validateRequestContract(req Request) error {
	if req.Version != Version {
		return schema.Errf("version", "unsupported protocol version")
	}
	if !validID(req.RequestID) {
		return schema.Errf("requestId", "invalid request identifier")
	}
	if !validID(req.ProfileID) || !validID(req.ProcessorID) || !validID(req.CredentialGeneration) {
		return schema.Errf("request", "invalid profile, processor or credential-generation binding")
	}
	if req.DeadlineUnixMS <= 0 {
		return schema.Errf("deadlineUnixMs", "invalid deadline")
	}
	switch req.ModelPolicy {
	case ModelAuto:
		if req.ModelID != "" {
			return schema.Errf("modelId", "must be empty for auto selection")
		}
		if req.UnknownProcessorPolicy != AllowUnknownProcessor {
			return ErrUnknownAutoProcessor
		}
	case ModelFixed:
		if err := schema.Text("modelId", req.ModelID, 1, 128); err != nil {
			return err
		}
		if req.UnknownProcessorPolicy != DenyUnknownProcessor && req.UnknownProcessorPolicy != AllowUnknownProcessor {
			return schema.Errf("unknownProcessorPolicy", "invalid policy")
		}
	default:
		return schema.Errf("modelPolicy", "must be auto or fixed")
	}
	if req.MaxOutputBytes < 1 || req.MaxOutputBytes > MaxResultBytes {
		return schema.Errf("maxOutputBytes", "must be between 1 and %d", MaxResultBytes)
	}
	if len(req.PayloadJSON) == 0 || len(req.PayloadJSON) > MaxPayloadBytes || !utf8.ValidString(req.PayloadJSON) {
		return schema.Errf("payloadJson", "invalid or oversized JSON payload")
	}
	var object map[string]json.RawMessage
	dec := json.NewDecoder(bytes.NewBufferString(req.PayloadJSON))
	if err := dec.Decode(&object); err != nil || object == nil {
		return schema.Errf("payloadJson", "must be a JSON object")
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return schema.Errf("payloadJson", "contains trailing JSON")
	}
	return nil
}

func ValidateResponse(req Request, resp Response) error {
	if err := validateRequestContract(req); err != nil {
		return schema.Errf("request", "invalid request contract")
	}
	if resp.Version != Version {
		return schema.Errf("version", "unsupported protocol version")
	}
	if !validID(resp.RequestID) || resp.RequestID != req.RequestID {
		return ErrCorrelation
	}
	if resp.ProfileID != req.ProfileID || resp.ProcessorID != req.ProcessorID ||
		resp.CredentialGeneration != req.CredentialGeneration {
		return schema.Errf("response", "profile, processor or credential-generation binding mismatch")
	}
	switch resp.Outcome {
	case OutcomeCompleted:
		if !time.UnixMilli(req.DeadlineUnixMS).After(time.Now()) {
			return schema.Errf("response", "completed result arrived after deadline")
		}
		if resp.ErrorCode != "" {
			return schema.Errf("errorCode", "must be empty for a completed response")
		}
		if len(resp.ResultJSON) == 0 || len(resp.ResultJSON) > req.MaxOutputBytes ||
			len(resp.ResultJSON) > MaxResultBytes || !json.Valid([]byte(resp.ResultJSON)) {
			return schema.Errf("resultJson", "invalid or oversized JSON result")
		}
		if !utf8.ValidString(resp.ResultJSON) {
			return schema.Errf("resultJson", "invalid UTF-8")
		}
		if resp.Attribution != nil {
			if resp.Attribution.ResolvedModel == "" && resp.Attribution.DownstreamProcessor == "" && resp.Attribution.ReportedProviderID == "" {
				return schema.Errf("attribution", "must contain reported model or processor information")
			}
			if err := optionalText("attribution.resolvedModel", resp.Attribution.ResolvedModel, 128); err != nil {
				return err
			}
			if err := optionalText("attribution.downstreamProcessor", resp.Attribution.DownstreamProcessor, 128); err != nil {
				return err
			}
			if err := optionalText("attribution.reportedProviderId", resp.Attribution.ReportedProviderID, 128); err != nil {
				return err
			}
		}
		if resp.Usage != nil && (resp.Usage.InputTokens < 0 || resp.Usage.OutputTokens < 0 ||
			resp.Usage.InputTokens > 1_000_000_000 || resp.Usage.OutputTokens > 1_000_000_000) {
			return schema.Errf("usage", "token counts are out of range")
		}
	case OutcomeFailed:
		if resp.ResultJSON != "" || resp.Attribution != nil || resp.Usage != nil {
			return schema.Errf("response", "failed outcomes cannot include result or usage data")
		}
		if !validErrorCode(resp.ErrorCode) {
			return schema.Errf("errorCode", "unsupported or missing error code")
		}
	case OutcomeUnknown:
		if resp.ResultJSON != "" || resp.ErrorCode != "" || resp.Attribution != nil || resp.Usage != nil {
			return schema.Errf("response", "unknown outcomes cannot include result or provider details")
		}
	default:
		return schema.Errf("outcome", "unsupported outcome")
	}
	return nil
}

func validID(s string) bool {
	if len(s) < 8 || len(s) > 64 {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z') && !(r >= 'A' && r <= 'Z') &&
			!(r >= '0' && r <= '9') && r != '-' && r != '_' {
			return false
		}
	}
	return true
}

func optionalText(path, value string, max int) error {
	if value == "" {
		return nil
	}
	if err := schema.Text(path, value, 1, max); err != nil {
		return err
	}
	return nil
}

func validErrorCode(code string) bool {
	switch code {
	case "cancelled", "denied", "rate_limited", "unavailable", "invalid_response", "internal",
		"runtime_start", "session_auth", "session_proxy", "session_network", "session_config", "session_other",
		"session_network_no_resolve", "session_network_no_connect", "session_network_no_tunnel", "session_network_tunnel",
		"session_auth_host", "session_auth_callback", "session_auth_expiry", "session_auth_401", "session_auth_403",
		"session_auth_permission", "session_auth_entitlement":
		return true
	default:
		return false
	}
}
