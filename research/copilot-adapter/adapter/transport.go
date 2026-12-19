package adapter

import (
	"bytes"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
)

const (
	maxSyntheticRequest  = 128 << 10
	maxSyntheticResponse = 32 << 10
)

type Operation string

const (
	OperationAuth      Operation = "auth"
	OperationRefresh   Operation = "refresh"
	OperationCatalog   Operation = "catalog"
	OperationInference Operation = "inference"
	OperationTelemetry Operation = "telemetry"
)

type OperationPolicy map[Operation]bool

// NewPolicyTransport allows only exact loopback HTTP endpoints with an
// explicitly enabled operation and bounded body sizes. The delegate must be
// direct transport and does not inherit proxy or environment settings.
func NewPolicyTransport(endpoint string, policy OperationPolicy) (*PolicyTransport, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "http" || u.User != nil || u.RawQuery != "" ||
		u.Fragment != "" || u.Path != "" || u.Hostname() == "" {
		return nil, errors.New("synthetic endpoint must be a bare loopback HTTP origin")
	}
	ip := net.ParseIP(u.Hostname())
	if ip == nil || !ip.IsLoopback() {
		return nil, errors.New("synthetic endpoint must use a loopback IP literal")
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil || port < 1 || port > 65535 {
		return nil, errors.New("synthetic endpoint must specify a valid port")
	}
	return &PolicyTransport{endpoint: u, policy: clonePolicy(policy), delegate: &http.Transport{Proxy: nil}}, nil
}

type PolicyTransport struct {
	endpoint *url.URL
	policy   OperationPolicy
	delegate http.RoundTripper
}

func (t *PolicyTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil || req.URL == nil || req.URL.Scheme != t.endpoint.Scheme ||
		req.URL.Host != t.endpoint.Host || req.URL.User != nil || req.URL.Fragment != "" ||
		req.URL.RawQuery != "" {
		return nil, errors.New("synthetic request destination denied")
	}
	op, method, ok := operationFor(req.URL.Path)
	if !ok || req.Method != method || !t.policy[op] {
		return nil, errors.New("synthetic operation denied")
	}
	if req.Header.Get("Authorization") != "" || req.Header.Get("Cookie") != "" ||
		req.Header.Get("Proxy-Authorization") != "" {
		return nil, errors.New("credential-bearing headers are forbidden in synthetic transport")
	}
	if req.Body == nil {
		req.Body = http.NoBody
	}
	body, err := io.ReadAll(io.LimitReader(req.Body, maxSyntheticRequest+1))
	closeErr := req.Body.Close()
	if err != nil || closeErr != nil || len(body) > maxSyntheticRequest {
		return nil, errors.New("synthetic request body rejected")
	}
	clone := req.Clone(req.Context())
	clone.Body = io.NopCloser(bytes.NewReader(body))
	clone.ContentLength = int64(len(body))
	response, err := t.delegate.RoundTrip(clone)
	if err != nil {
		return nil, errors.New("synthetic endpoint request failed")
	}
	if response == nil || response.Body == nil {
		return nil, errors.New("synthetic endpoint returned no response")
	}
	responseBody, readErr := io.ReadAll(io.LimitReader(response.Body, maxSyntheticResponse+1))
	closeErr = response.Body.Close()
	if readErr != nil || closeErr != nil || len(responseBody) > maxSyntheticResponse {
		return nil, errors.New("synthetic endpoint response rejected")
	}
	if response.StatusCode >= 300 && response.StatusCode < 400 {
		return nil, errors.New("synthetic endpoint redirect denied")
	}
	response.Body = io.NopCloser(bytes.NewReader(responseBody))
	response.ContentLength = int64(len(responseBody))
	response.Header.Set("Content-Length", strconv.Itoa(len(responseBody)))
	return response, nil
}

func operationFor(path string) (Operation, string, bool) {
	switch path {
	case "/auth":
		return OperationAuth, http.MethodPost, true
	case "/refresh":
		return OperationRefresh, http.MethodPost, true
	case "/models":
		return OperationCatalog, http.MethodGet, true
	case "/inference":
		return OperationInference, http.MethodPost, true
	case "/telemetry":
		return OperationTelemetry, http.MethodPost, true
	default:
		return "", "", false
	}
}

func clonePolicy(policy OperationPolicy) OperationPolicy {
	cloned := make(OperationPolicy, len(policy))
	for operation, allowed := range policy {
		cloned[operation] = allowed
	}
	return cloned
}
