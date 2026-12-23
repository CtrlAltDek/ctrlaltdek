package adapterprotocol

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func testRequest(now time.Time) Request {
	return Request{
		Version:                Version,
		RequestID:              "request-12345678",
		ProfileID:              "profile-gaia",
		ProcessorID:            "processor-copilot",
		CredentialGeneration:   "generation-0001",
		DeadlineUnixMS:         now.Add(time.Minute).UnixMilli(),
		ModelPolicy:            ModelFixed,
		ModelID:                "model-a",
		UnknownProcessorPolicy: DenyUnknownProcessor,
		PayloadJSON:            `{"prompt":"synthetic"}`,
		MaxOutputBytes:         1024,
	}
}

func testResponse(req Request, outcome Outcome) Response {
	return Response{
		Version: Version, RequestID: req.RequestID, ProfileID: req.ProfileID,
		ProcessorID: req.ProcessorID, CredentialGeneration: req.CredentialGeneration,
		Outcome: outcome,
	}
}

func TestRequestRoundTripAndAutoProcessorPolicy(t *testing.T) {
	now := time.Now()
	req := testRequest(now)
	wire, err := EncodeRequest(req, now)
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeRequest(wire, now)
	if err != nil || got != req {
		t.Fatalf("request round trip: %+v, %v", got, err)
	}

	req.ModelPolicy, req.ModelID = ModelAuto, ""
	if _, err := EncodeRequest(req, now); !errors.Is(err, ErrUnknownAutoProcessor) {
		t.Fatalf("auto without explicit unknown-processor authorization: %v", err)
	}
	req.UnknownProcessorPolicy = AllowUnknownProcessor
	if _, err := EncodeRequest(req, now); err != nil {
		t.Fatalf("explicitly authorized auto policy rejected: %v", err)
	}
}

func TestDecodeRequestRejectsMalformedAndUnboundedFrames(t *testing.T) {
	now := time.Now()
	valid, _ := json.Marshal(testRequest(now))
	cases := map[string][]byte{
		"malformed":         []byte(`{"version":`),
		"unknown token key": []byte(strings.TrimSuffix(string(valid), "}") + `,"token":"synthetic-secret"}`),
		"duplicate key":     []byte(strings.Replace(string(valid), `"version":1`, `"version":1,"version":1`, 1)),
		"trailing value":    append(append([]byte(nil), valid...), []byte(` {}`)...),
		"oversized":         []byte(strings.Repeat("x", MaxRequestBytes+1)),
	}
	for name, wire := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := DecodeRequest(wire, now)
			if err == nil {
				t.Fatal("invalid request accepted")
			}
			if strings.Contains(err.Error(), "synthetic-secret") {
				t.Fatal("error disclosed input value")
			}
		})
	}
}

func TestValidateRequestBoundsPayloadAndDeadline(t *testing.T) {
	now := time.Now()
	for name, mutate := range map[string]func(*Request){
		"invalid payload":    func(r *Request) { r.PayloadJSON = `{"x":` },
		"payload not object": func(r *Request) { r.PayloadJSON = `[]` },
		"payload trailing":   func(r *Request) { r.PayloadJSON = `{} {}` },
		"payload too large":  func(r *Request) { r.PayloadJSON = `{"x":"` + strings.Repeat("x", MaxPayloadBytes) + `"}` },
		"expired":            func(r *Request) { r.DeadlineUnixMS = now.Add(-time.Second).UnixMilli() },
		"too far":            func(r *Request) { r.DeadlineUnixMS = now.Add(MaxDeadline + time.Second).UnixMilli() },
		"fixed without id":   func(r *Request) { r.ModelID = "" },
	} {
		t.Run(name, func(t *testing.T) {
			req := testRequest(now)
			mutate(&req)
			if err := ValidateRequest(req, now); err == nil {
				t.Fatal("invalid request accepted")
			}
		})
	}
}

func TestResponseValidationAndCorrelation(t *testing.T) {
	req := testRequest(time.Now())
	valid := testResponse(req, OutcomeCompleted)
	valid.ResultJSON = `{"message":"ok"}`
	wire, err := EncodeResponse(req, valid)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := DecodeResponse(wire, req); err != nil || got.Outcome != OutcomeCompleted {
		t.Fatalf("response round trip: %+v, %v", got, err)
	}

	crossProfile := testResponse(req, OutcomeUnknown)
	crossProfile.ProfileID = "profile-other"
	crossGeneration := testResponse(req, OutcomeUnknown)
	crossGeneration.CredentialGeneration = "generation-old"
	cases := map[string]Response{
		"mismatched correlation":      {Version: Version, RequestID: "different-123456", ProfileID: req.ProfileID, ProcessorID: req.ProcessorID, CredentialGeneration: req.CredentialGeneration, Outcome: OutcomeUnknown},
		"cross-profile substitution":  crossProfile,
		"stale credential generation": crossGeneration,
		"unknown outcome with result": withResult(testResponse(req, OutcomeUnknown), `{"message":"late"}`),
		"failed with provider detail": withUsage(testResponse(req, OutcomeFailed), &Usage{}),
		"failed unknown code":         withError(testResponse(req, OutcomeFailed), "private_token_value"),
		"completed malformed JSON":    withResult(testResponse(req, OutcomeCompleted), `{"message":`),
		"completed oversized":         withResult(testResponse(req, OutcomeCompleted), `"`+strings.Repeat("x", req.MaxOutputBytes)+`"`),
		"negative usage":              withUsage(withResult(testResponse(req, OutcomeCompleted), `{}`), &Usage{InputTokens: -1}),
		"empty attribution":           withAttribution(withResult(testResponse(req, OutcomeCompleted), `{}`), &Attribution{}),
		"oversized provider":          withAttribution(withResult(testResponse(req, OutcomeCompleted), `{}`), &Attribution{ReportedProviderID: strings.Repeat("x", 129)}),
	}
	for name, resp := range cases {
		t.Run(name, func(t *testing.T) {
			if err := ValidateResponse(req, resp); err == nil {
				t.Fatal("invalid response accepted")
			}
		})
	}
	if err := ValidateResponse(req, withError(testResponse(req, OutcomeFailed), "cancelled")); err != nil {
		t.Fatalf("closed failure response rejected: %v", err)
	}
	if err := ValidateResponse(req, testResponse(req, OutcomeUnknown)); err != nil {
		t.Fatalf("ambiguous response rejected: %v", err)
	}
	resp := withResult(testResponse(req, OutcomeCompleted), `{}`)
	resp.Attribution, resp.Usage = &Attribution{ReportedProviderID: "reported-provider"}, &Usage{InputTokens: 10, OutputTokens: 4}
	wire, err = EncodeResponse(req, resp)
	if err != nil {
		t.Fatalf("optional post-transfer metadata rejected: %v", err)
	}
	got, err := DecodeResponse(wire, req)
	if err != nil || got.Attribution == nil || got.Attribution.ReportedProviderID != "reported-provider" ||
		got.Attribution.DownstreamProcessor != "" {
		t.Fatalf("reported provider was lost or treated as a downstream processor: %+v, %v", got, err)
	}
}

func TestDecodeResponseRejectsUnknownFieldsWithoutEchoingSecrets(t *testing.T) {
	req := testRequest(time.Now())
	wire := []byte(`{"version":1,"requestId":"request-12345678","profileId":"profile-gaia","processorId":"processor-copilot","credentialGeneration":"generation-0001","outcome":"failed","errorCode":"cancelled","accessToken":"synthetic-secret"}`)
	_, err := DecodeResponse(wire, req)
	if err == nil || strings.Contains(err.Error(), "synthetic-secret") {
		t.Fatalf("unexpected error or secret echo: %v", err)
	}
}

func TestExpiredRequestAllowsUnknownButNotLateResult(t *testing.T) {
	req := testRequest(time.Now())
	req.DeadlineUnixMS = time.Now().Add(-time.Second).UnixMilli()
	unknown := testResponse(req, OutcomeUnknown)
	wire, err := EncodeResponse(req, unknown)
	if err != nil {
		t.Fatalf("cannot report ambiguous timeout: %v", err)
	}
	if _, err := DecodeResponse(wire, req); err != nil {
		t.Fatalf("cannot decode ambiguous timeout: %v", err)
	}
	completed := withResult(testResponse(req, OutcomeCompleted), `{}`)
	if _, err := EncodeResponse(req, completed); err == nil {
		t.Fatal("late successful result accepted")
	}
}

func TestNetworkDiagnosticResponseCodes(t *testing.T) {
	req := testRequest(time.Now())
	for _, code := range []string{"session_network_no_resolve", "session_network_no_connect", "session_network_no_tunnel", "session_network_tunnel"} {
		response := withError(testResponse(req, OutcomeFailed), code)
		wire, err := EncodeResponse(req, response)
		if err != nil {
			t.Fatalf("encode %s: %v", code, err)
		}
		decoded, err := DecodeResponse(wire, req)
		if err != nil || decoded.ErrorCode != code {
			t.Fatalf("decode %s: %v", code, err)
		}
	}
}

func withResult(resp Response, result string) Response {
	resp.ResultJSON = result
	return resp
}

func withError(resp Response, code string) Response {
	resp.ErrorCode = code
	return resp
}

func withUsage(resp Response, usage *Usage) Response {
	resp.Usage = usage
	return resp
}

func withAttribution(resp Response, attribution *Attribution) Response {
	resp.Attribution = attribution
	return resp
}
