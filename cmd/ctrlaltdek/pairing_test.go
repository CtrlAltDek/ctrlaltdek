//go:build unix

package main

import (
	"bytes"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ctrlaltdek/ctrlaltdek/internal/app"
	"github.com/ctrlaltdek/ctrlaltdek/internal/server"
	"github.com/ctrlaltdek/ctrlaltdek/internal/store"
)

func TestLocalPairing(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "pair.sock")
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if ln, err := listenPairing(path); err == nil {
		ln.Close()
		t.Fatal("listened in a shared directory")
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	a, err := app.New(t.Context(), app.Config{Fixture: true, Store: store.Memory})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close() })
	srv := server.New(a, nil, server.Options{AllowedHosts: []string{"localhost:7317"}})
	ln, err := listenPairing(path)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- servePairing(ln, srv.IssuePairingToken, slog.Default()) }()
	t.Cleanup(func() {
		ln.Close()
		if err := <-done; !errors.Is(err, net.ErrClosed) {
			t.Errorf("pairing listener: %v", err)
		}
	})
	request := func() string {
		t.Helper()
		var out bytes.Buffer
		if err := requestPairingToken(path, &out); err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(out.String())
	}
	pair := func(code string, want int) {
		t.Helper()
		const origin = "http://localhost:7317"
		req := httptest.NewRequest("POST", origin+"/v1/session/pair", strings.NewReader(`{"token":"`+code+`"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", origin)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Fatalf("pairing returned HTTP %d, want %d", rec.Code, want)
		}
	}
	first := request()
	pair(first, http.StatusOK)
	pair(first, http.StatusUnauthorized)
	pair(request(), http.StatusOK)
	pair(first, http.StatusUnauthorized)
}
