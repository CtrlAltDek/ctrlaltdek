package main

import (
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
