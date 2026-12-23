package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ctrlaltdek/ctrlaltdek/internal/app"
	"github.com/ctrlaltdek/ctrlaltdek/internal/audit"
	"github.com/ctrlaltdek/ctrlaltdek/internal/broker"
	"github.com/ctrlaltdek/ctrlaltdek/internal/profile"
	"github.com/ctrlaltdek/ctrlaltdek/internal/store"
)

const copilotAutoPath = "/v1/agent/copilot-auto"

type responseTrialStore struct {
	*store.Store
	identity profile.Identity
	failure  string
}

func (s *responseTrialStore) Profile() profile.Identity { return s.identity }

func (s *responseTrialStore) CommitPolicy(r audit.Record, changes []audit.Change) error {
	if r.Kind == "model.transfer" && s.failure == "before" {
		return errors.New("synthetic audit refusal")
	}
	if err := s.Store.CommitPolicy(r, changes); err != nil {
		return err
	}
	if r.Kind == "model.transfer" && s.failure == "after" {
		return audit.ErrUncertain
	}
	return nil
}

func TestCopilotAutoBoundTrialFailureClassification(t *testing.T) {
	for _, mode := range []string{"trial", "production"} {
		for _, tc := range []struct {
			name, failure, want string
			release             bool
			prior               bool
		}{
			{"preflight-refusal", "", "not_released", false, false},
			{"completed-debit-then-failure", "", "outcome_unknown", true, false},
			{"audit-refusal", "before", "outcome_unknown", true, false},
			{"uncertain-audit-debit", "after", "outcome_unknown", true, false},
			{"prior-debit-then-uncertain-audit", "after", "outcome_unknown", true, true},
		} {
			t.Run(mode+"/"+tc.name, func(t *testing.T) {
				h, cfg := newViewDecisionSetup(t)
				id := h.app.Profile
				id.Persistent = true
				storage := &responseTrialStore{Store: h.app.Store, identity: id}
				cfg.Persist = storage
				var err error
				cfg.Audit, err = audit.Open(storage)
				if err != nil {
					t.Fatal(err)
				}
				cfg.LiveTransfer.LiveTrial = true
				cfg.LiveTransfer.MaxTotalReleases = 2
				cfg.LiveTransfer.MaxReleases = 2
				if mode == "production" {
					cfg.LiveTransfer.UserRequested, cfg.LiveTransfer.LiveTrial = true, false
					cfg.LiveTransfer.MaxTotalReleases, cfg.LiveTransfer.MaxReleases = 0, 0
					cfg.LiveTransfer.Scope.TTL = 0
					h.app.Broker, err = broker.NewLiveInference(cfg, id)
				} else {
					h.app.Broker, err = broker.NewLiveTrial(cfg, id)
				}
				if err != nil {
					t.Fatal(err)
				}
				if tc.prior {
					transfer, ok := h.app.Broker.CopilotAutoTransfer()
					if !ok {
						t.Fatal("missing synthetic trial authority")
					}
					if err := transfer.Release(t.Context(), "Prior synthetic debit.", func(broker.CopilotAutoRequest) {}); err != nil {
						t.Fatal(err)
					}
				}
				storage.failure = tc.failure
				req := httptest.NewRequest("POST", copilotAutoPath, strings.NewReader(`{"prompt":"hello","workspace":"personal"}`))
				w := httptest.NewRecorder()
				released := false
				err = h.srv.handleCopilotAuto(w, req, func(ctx context.Context, _ copilotAutoRequest) (copilotAutoResult, error) {
					if tc.release {
						transfer, ok := h.app.Broker.CopilotAutoTransfer()
						if !ok {
							t.Fatal("missing synthetic trial authority")
						}
						if err := transfer.Release(ctx, "Synthetic route contract.", func(broker.CopilotAutoRequest) { released = true }); err != nil {
							return copilotAutoResult{}, err
						}
					}
					return copilotAutoResult{}, errors.New("sensitive synthetic runtime detail")
				})
				if err != nil || w.Code != http.StatusServiceUnavailable ||
					!strings.Contains(w.Body.String(), `"code":"`+tc.want+`"`) ||
					strings.Contains(w.Body.String(), "sensitive") || released != (tc.release && tc.failure == "") {
					t.Fatalf("status=%d released=%v error=%v body=%s", w.Code, released, err, w.Body.String())
				}
				if tc.prior && h.srv.counters()["modelSubmissions"] != 1 {
					t.Fatal("uncertain commit hid the last confirmed submission count")
				}
			})
		}
	}
}

func TestCopilotAutoSerializesRequestsThroughCancellationCleanup(t *testing.T) {
	h, _ := newViewDecisionSetup(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	cleanup, finish := context.WithCancel(t.Context())
	defer finish()
	started := make(chan struct{})
	done := make(chan error, 1)
	request := func() *http.Request {
		return httptest.NewRequest("POST", copilotAutoPath, strings.NewReader(`{"prompt":"hello","workspace":"personal"}`))
	}
	go func() {
		done <- h.srv.handleCopilotAuto(httptest.NewRecorder(), request().WithContext(ctx),
			func(ctx context.Context, _ copilotAutoRequest) (copilotAutoResult, error) {
				close(started)
				<-ctx.Done()
				<-cleanup.Done()
				return copilotAutoResult{}, ctx.Err()
			})
	}()
	<-started
	for range 2 {
		w := httptest.NewRecorder()
		err := h.srv.handleCopilotAuto(w, request(), func(context.Context, copilotAutoRequest) (copilotAutoResult, error) {
			t.Fatal("duplicate request reached the runner before cleanup")
			return copilotAutoResult{}, nil
		})
		if err != nil || w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "request_in_progress") {
			t.Fatalf("concurrent request was not refused: %v %d %s", err, w.Code, w.Body.String())
		}
		cancel()
	}
	finish()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	if err := h.srv.handleCopilotAuto(w, request(), func(context.Context, copilotAutoRequest) (copilotAutoResult, error) {
		return copilotAutoResult{Message: "synthetic"}, nil
	}); err != nil || w.Code != http.StatusOK {
		t.Fatalf("cleanup did not release the request slot: %v %d", err, w.Code)
	}
}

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
		`{"prompt":"x","workspace":"personal","sourceId":"public-blog"}`,
		`{"prompt":"x","workspace":"personal","viewId":"selected","revision":1,"sourceId":"../outside"}`,
		`{"prompt":"x","workspace":"personal","viewId":"selected","revision":1,"patch":{}}`,
		`{"prompt":"x","Prompt":"x","workspace":"personal","viewId":"selected","revision":1}`,
		`{"prompt":"x","workspace":"personal","viewId":"selected","revision":1} {}`,
		`{"prompt":"` + strings.Repeat("x", 4001) + `","workspace":"personal","viewId":"selected","revision":1}`,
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
				if ctx != req.Context() || got != (copilotAutoRequest{Prompt: "hello", Workspace: "personal", ViewID: "selected", Revision: 2}) {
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
				if len(body) != 2 || string(body["code"]) != `"outcome_unknown"` || strings.Contains(w.Body.String(), "sensitive") || strings.Contains(w.Body.String(), "must not leak") {
					t.Fatalf("failure leaked details: %s", w.Body.String())
				}
			} else if len(body) != 2 || string(body["message"]) != `"`+tc.result.Message+`"` || (tc.result.Proposal == nil) != (string(body["proposal"]) == "null") {
				t.Fatalf("unexpected result: %s", w.Body.String())
			}
		})
	}
}

func TestCopilotAutoReportsSelectedQueryDenial(t *testing.T) {
	h := newLiveHarness(t)
	req := httptest.NewRequest("POST", copilotAutoPath, strings.NewReader(`{"prompt":"hello","workspace":"personal","viewId":"selected","revision":2}`))
	w := httptest.NewRecorder()
	err := h.srv.handleCopilotAuto(w, req, func(context.Context, copilotAutoRequest) (copilotAutoResult, error) {
		return copilotAutoResult{}, errors.Join(broker.ErrTransferDenied, broker.ErrSelectedQueryUnauthorized)
	})
	if err != nil || w.Code != http.StatusForbidden ||
		!strings.Contains(w.Body.String(), `"code":"selected_query_scope"`) ||
		!strings.Contains(w.Body.String(), "request was not sent") {
		t.Fatalf("selected query denial: status=%d body=%s err=%v", w.Code, w.Body.String(), err)
	}
}

func TestCopilotAutoReportsSelectedSourceDenial(t *testing.T) {
	h := newLiveHarness(t)
	req := httptest.NewRequest("POST", copilotAutoPath, strings.NewReader(`{"prompt":"hello","workspace":"personal","viewId":"selected","revision":2}`))
	w := httptest.NewRecorder()
	err := h.srv.handleCopilotAuto(w, req, func(context.Context, copilotAutoRequest) (copilotAutoResult, error) {
		return copilotAutoResult{}, errors.Join(broker.ErrTransferDenied, broker.ErrSelectedSourceUnauthorized)
	})
	if err != nil || w.Code != http.StatusForbidden ||
		!strings.Contains(w.Body.String(), `"code":"selected_source_scope"`) ||
		!strings.Contains(w.Body.String(), "request was not sent") {
		t.Fatalf("selected source denial: status=%d body=%s err=%v", w.Code, w.Body.String(), err)
	}
}

func TestCopilotAutoTrialAcceptsOrdinaryPromptsAndSelectedViews(t *testing.T) {
	h := newLiveHarness(t)
	h.app.Cfg.ApexTrial = &app.ApexTrialConfig{}
	for _, tc := range []struct {
		body       string
		wantStatus int
		wantCalled bool
		wantErr    bool
	}{
		{`{"prompt":"hello","workspace":"personal"}`, http.StatusOK, true, false},
		{`{"prompt":"hello","workspace":"personal","viewId":"operator-view","revision":1}`, http.StatusOK, true, false},
		{`{"prompt":"` + strings.Repeat("x", 4000) + `","workspace":"personal"}`, http.StatusOK, true, false},
		{`{"prompt":"` + strings.Repeat("x", 4001) + `","workspace":"personal"}`, http.StatusOK, false, true},
		{`{"prompt":"hello","workspace":"personal","syntheticOnly":true}`, http.StatusOK, false, true},
	} {
		req := httptest.NewRequest("POST", copilotAutoPath, strings.NewReader(tc.body))
		w := httptest.NewRecorder()
		called := false
		err := h.srv.handleCopilotAuto(w, req, func(_ context.Context, got copilotAutoRequest) (copilotAutoResult, error) {
			called = true
			return copilotAutoResult{Message: "hello"}, nil
		})
		if (err != nil) != tc.wantErr || w.Code != tc.wantStatus || called != tc.wantCalled {
			t.Fatalf("body=%s status=%d called=%v err=%v", tc.body, w.Code, called, err)
		}
	}
}

func TestCopilotAutoPromptWithoutView(t *testing.T) {
	h := newLiveHarness(t)
	req := httptest.NewRequest("POST", copilotAutoPath, strings.NewReader(`{"prompt":"hello","workspace":"personal","viewId":"","revision":0}`))
	w := httptest.NewRecorder()
	err := h.srv.handleCopilotAuto(w, req, func(_ context.Context, got copilotAutoRequest) (copilotAutoResult, error) {
		if got.ViewID != "" || got.Revision != 0 {
			t.Fatalf("unexpected view selection: %+v", got)
		}
		return copilotAutoResult{Message: "hello"}, nil
	})
	if err != nil || w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"proposal":null`) {
		t.Fatalf("status=%d err=%v body=%s", w.Code, err, w.Body.String())
	}
}

func TestCopilotAutoBindsSourceSelectionToView(t *testing.T) {
	h := newLiveHarness(t)
	req := httptest.NewRequest("POST", copilotAutoPath, strings.NewReader(
		`{"prompt":"Create a column","workspace":"personal","viewId":"selected","revision":2,"sourceId":"public-blog"}`))
	w := httptest.NewRecorder()
	err := h.srv.handleCopilotAuto(w, req, func(_ context.Context, got copilotAutoRequest) (copilotAutoResult, error) {
		if got.SourceID != "public-blog" || got.ViewID != "selected" || got.Revision != 2 {
			t.Fatalf("source selection was not bound to selected view: %+v", got)
		}
		return copilotAutoResult{Message: "proposed"}, nil
	})
	if err != nil || w.Code != http.StatusOK {
		t.Fatalf("status=%d err=%v body=%s", w.Code, err, w.Body.String())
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
