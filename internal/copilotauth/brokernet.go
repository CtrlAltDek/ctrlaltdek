package copilotauth

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"strings"

	"github.com/ctrlaltdek/ctrlaltdek/internal/brokernet"
)

const (
	DeviceOperation   brokernet.Operation = "github.oauth.device"
	PollOperation     brokernet.Operation = "github.oauth.poll"
	IdentityOperation brokernet.Operation = "github.oauth.identity"
	RefreshOperation  brokernet.Operation = "github.oauth.refresh"
	RevokeOperation   brokernet.Operation = "github.oauth.revoke"
)

type brokerHTTP interface {
	Matches(brokernet.Operation, string, string) bool
	Do(ctx context.Context, op brokernet.Operation, body []byte, headers http.Header) (brokernet.Response, error)
}

// BrokerIdentityRoute binds the fixed GitHub identity check to an existing
// broker client. It does not configure or authorize an outbound route.
func BrokerIdentityRoute(client *brokernet.Client) (http.RoundTripper, error) {
	if client == nil || !client.Matches(IdentityOperation, http.MethodGet, identityURL) {
		return nil, ErrInvalid
	}
	return brokerRoute{client: client, op: IdentityOperation, method: http.MethodGet, endpoint: identityURL}, nil
}

// BrokerRoutes binds each OAuth operation to its documented fixed endpoint.
// The supplied client and its explicit egress route must be created by
// trusted broker wiring; the adapter cannot select or invoke these routes.
func BrokerRoutes(client *brokernet.Client, clientID string) (GitHubRoutes, error) {
	if client == nil {
		return GitHubRoutes{}, ErrInvalid
	}
	return brokerRoutes(client, clientID)
}

func brokerRoutes(client brokerHTTP, clientID string) (GitHubRoutes, error) {
	if client == nil || !validClientID(clientID) {
		return GitHubRoutes{}, ErrInvalid
	}
	specs := []struct {
		op       brokernet.Operation
		method   string
		endpoint string
	}{
		{DeviceOperation, http.MethodPost, deviceEndpoint},
		{PollOperation, http.MethodPost, tokenEndpoint},
		{IdentityOperation, http.MethodGet, identityURL},
		{RefreshOperation, http.MethodPost, tokenEndpoint},
		{RevokeOperation, http.MethodDelete, "https://api.github.com/applications/" + clientID + "/grant"},
	}
	routes := make([]http.RoundTripper, 0, len(specs))
	for _, spec := range specs {
		if !client.Matches(spec.op, spec.method, spec.endpoint) {
			return GitHubRoutes{}, ErrInvalid
		}
		routes = append(routes, brokerRoute{client: client, op: spec.op, method: spec.method, endpoint: spec.endpoint})
	}
	return GitHubRoutes{Device: routes[0], Poll: routes[1], Identity: routes[2], Refresh: routes[3], Revoke: routes[4]}, nil
}

type brokerRoute struct {
	client           brokerHTTP
	op               brokernet.Operation
	method, endpoint string
}

func (r brokerRoute) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil || req.URL == nil || req.URL.String() != r.endpoint || req.Method != r.method ||
		(req.Host != "" && !strings.EqualFold(req.Host, req.URL.Host)) {
		if req != nil && req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, errGitHub
	}
	var body []byte
	if req.Body != nil {
		var err error
		body, err = io.ReadAll(io.LimitReader(req.Body, maxBody+1))
		closeErr := req.Body.Close()
		if err != nil || closeErr != nil || len(body) > maxBody {
			clear(body)
			return nil, errGitHub
		}
	}
	defer clear(body)
	response, err := r.client.Do(req.Context(), r.op, body, req.Header)
	if err != nil {
		return nil, errGitHub
	}
	return &http.Response{
		StatusCode: response.Status, Header: response.Headers, Request: req,
		Body:          &clearingBody{reader: bytes.NewReader(response.Body), data: response.Body},
		ContentLength: int64(len(response.Body)),
	}, nil
}

type clearingBody struct {
	reader *bytes.Reader
	data   []byte
}

func (b *clearingBody) Read(p []byte) (int, error) {
	if b.reader == nil {
		return 0, http.ErrBodyReadAfterClose
	}
	return b.reader.Read(p)
}

func (b *clearingBody) Close() error {
	clear(b.data)
	b.data = nil
	b.reader = nil
	return nil
}
