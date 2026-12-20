package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ctrlaltdek/ctrlaltdek/internal/broker"
)

const copilotAutoPath = "/v1/agent/copilot-auto"

func TestCopilotAutoAvailability(t *testing.T) {
	for _, live := range []bool{false, true} {
		t.Run(map[bool]string{false: "fixture", true: "live"}[live], func(t *testing.T) {
			var h *harness
			if live {
				h = newLiveHarness(t)
			} else {
				h = newHarness(t)
			}
			resp := h.do("GET", copilotAutoPath, nil, nil)
			if resp.StatusCode != http.StatusUnauthorized {
				t.Fatalf("unpaired: %d", resp.StatusCode)
			}
			resp.Body.Close()
			h.pair()
			resp = h.do("GET", copilotAutoPath, nil, nil)
			if resp.StatusCode != http.StatusOK || resp.Header.Get("Cache-Control") != "no-store" {
				t.Fatalf("availability: %d", resp.StatusCode)
			}
			var got struct {
				Available bool   `json:"available"`
				Reason    string `json:"reason"`
			}
			decodeBody(t, resp, &got)
			if got.Available || got.Reason == "" {
				t.Fatalf("availability: %+v", got)
			}
		})
	}
}

func TestCopilotAutoAuthenticationAndDefaultDenial(t *testing.T) {
	for _, live := range []bool{false, true} {
		t.Run(map[bool]string{false: "fixture", true: "live"}[live], func(t *testing.T) {
			var h *harness
			if live {
				h = newLiveHarness(t)
			} else {
				h = newHarness(t)
			}
			body := map[string]any{"prompt": "Suggest a title", "workspace": "personal", "viewId": "selected", "revision": 1}
			if r := h.do("POST", copilotAutoPath, body, nil); r.StatusCode != http.StatusUnauthorized {
				t.Fatalf("unpaired: %d", r.StatusCode)
			}
			h.pair()
			for name, modify := range map[string]func(*http.Request){
				"csrf":   func(r *http.Request) { r.Header.Del("X-CAD-CSRF") },
				"origin": func(r *http.Request) { r.Header.Set("Origin", "http://evil.example") },
				"fetch":  func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") },
				"host":   func(r *http.Request) { r.Host = "evil.example" },
			} {
				r := h.do("POST", copilotAutoPath, body, modify)
				if r.StatusCode < 400 || r.StatusCode == http.StatusServiceUnavailable {
					t.Errorf("%s: %d", name, r.StatusCode)
				}
				r.Body.Close()
			}
			r := h.do("POST", copilotAutoPath, body, nil)
			if r.StatusCode != http.StatusServiceUnavailable {
				t.Fatalf("default denial: %d", r.StatusCode)
			}
			r.Body.Close()
		})
	}
}

func TestCopilotAutoRequestValidation(t *testing.T) {
	h := newLiveHarness(t)
	h.pair()
	cases := []string{
		`{}`,
		`{"prompt":" ","workspace":"personal","viewId":"selected","revision":1}`,
		`{"prompt":"x","workspace":"../bad","viewId":"selected","revision":1}`,
		`{"prompt":"x","workspace":"personal","viewId":"","revision":1}`,
		`{"prompt":"x","workspace":"personal","viewId":"selected","revision":0}`,
		`{"prompt":"x","workspace":"personal","viewId":"selected","revision":1.5}`,
		`{"prompt":"x","workspace":"personal","viewId":"selected","revision":1,"patch":{}}`,
		`{"prompt":"x","Prompt":"x","workspace":"personal","viewId":"selected","revision":1}`,
		`{"prompt":"x","workspace":"personal","viewId":"selected","revision":1} {}`,
		`{"prompt":"` + strings.Repeat("x", 1001) + `","workspace":"personal","viewId":"selected","revision":1}`,
	}
	for _, body := range cases {
		req, _ := http.NewRequest("POST", h.ts.URL+copilotAutoPath, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", h.origin)
		req.Header.Set("X-CAD-CSRF", h.csrf)
		r, err := h.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		if r.StatusCode != http.StatusUnprocessableEntity {
			t.Errorf("%s: %d", body, r.StatusCode)
		}
		r.Body.Close()
	}
}

func TestCopilotAutoResponseHandling(t *testing.T) {
	h := newLiveHarness(t)
	for _, tc := range []struct {
		name     string
		result   copilotAutoResult
		err      error
		wantCode int
	}{
		{"message only", copilotAutoResult{Message: "hello"}, nil, http.StatusOK},
		{"proposal", copilotAutoResult{Message: "proposed", Proposal: &broker.ViewPatchProposal{ID: "proposal"}}, nil, http.StatusOK},
		{"failure", copilotAutoResult{Message: "must not leak"}, errors.New("sensitive runtime detail"), http.StatusServiceUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest("POST", copilotAutoPath, strings.NewReader(`{"prompt":"hello","workspace":"personal","viewId":"selected","revision":2}`))
			w := httptest.NewRecorder()
			called := false
			err := h.srv.handleCopilotAuto(w, req, func(ctx context.Context, got copilotAutoRequest) (copilotAutoResult, error) {
				called = true
				if ctx != req.Context() || got != (copilotAutoRequest{"hello", "personal", "selected", 2}) {
					t.Fatalf("incorrect input: %+v", got)
				}
				return tc.result, tc.err
			})
			if err != nil || !called || w.Code != tc.wantCode {
				t.Fatalf("called=%v status=%d err=%v", called, w.Code, err)
			}
			var body map[string]json.RawMessage
			if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			if tc.err != nil {
				if len(body) != 1 || strings.Contains(w.Body.String(), "sensitive") || strings.Contains(w.Body.String(), "must not leak") {
					t.Fatalf("failure leaked details: %s", w.Body.String())
				}
			} else if len(body) != 2 || string(body["message"]) != `"`+tc.result.Message+`"` || (tc.result.Proposal == nil) != (string(body["proposal"]) == "null") {
				t.Fatalf("unexpected result: %s", w.Body.String())
			}
		})
	}
}

func TestCopilotAutoFixtureNeverRuns(t *testing.T) {
	h := newHarness(t)
	req := httptest.NewRequest("POST", copilotAutoPath, strings.NewReader(`{"prompt":"hello","workspace":"personal","viewId":"selected","revision":1}`))
	w := httptest.NewRecorder()
	err := h.srv.handleCopilotAuto(w, req, func(context.Context, copilotAutoRequest) (copilotAutoResult, error) {
		t.Fatal("fixture invoked runner")
		return copilotAutoResult{}, nil
	})
	if err != nil || w.Code != http.StatusServiceUnavailable {
		t.Fatalf("status=%d err=%v", w.Code, err)
	}
}
