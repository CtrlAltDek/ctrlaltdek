package main

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestSessionFailureClassDoesNotExposeErrorText(t *testing.T) {
	got := sessionFailureClass(errors.New("sandbox unavailable: synthetic-private-value"))
	if got != "sandbox,unavailable" || strings.Contains(got, "synthetic-private-value") {
		t.Fatalf("unexpected failure class %q", got)
	}
	if got := sessionFailureClass(errors.New("synthetic-private-value")); got != "other" {
		t.Fatalf("unexpected failure class %q", got)
	}
}

func TestSessionBlockedOffline(t *testing.T) {
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	for _, tt := range []struct {
		name          string
		err           error
		ctx           context.Context
		delivered     int64
		before, after int64
		want          bool
	}{
		{"token network failure", errors.New("token network failed"), context.Background(), 1, 0, 0, true},
		{"proxy during session", errors.New("proxy denied"), context.Background(), 1, 1, 2, true},
		{"unrelated failure", errors.New("other failure"), context.Background(), 1, 1, 2, false},
		{"proxy only at startup", errors.New("other failure"), context.Background(), 1, 1, 1, false},
		{"missing credential", errors.New("token network failed"), context.Background(), 0, 0, 1, false},
		{"cancelled", errors.New("token network failed"), cancelled, 1, 0, 1, false},
		{"no error", nil, context.Background(), 1, 0, 1, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := sessionBlockedOffline(tt.err, tt.ctx, tt.delivered, tt.before, tt.after); got != tt.want {
				t.Fatalf("got %t, want %t", got, tt.want)
			}
		})
	}
}
