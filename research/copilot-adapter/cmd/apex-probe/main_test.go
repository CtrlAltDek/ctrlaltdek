package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/adapterprotocol"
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

func TestLabChannelSupportsBoundedPipeIO(t *testing.T) {
	input, inputPeer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer input.Close()
	defer inputPeer.Close()
	outputPeer, output, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer outputPeer.Close()
	defer output.Close()
	channel, err := newLabChannel(input, output)
	if err != nil {
		t.Fatal(err)
	}
	defer channel.Close()
	if _, err := inputPeer.Write([]byte("in")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2)
	if _, err := io.ReadFull(channel, buf); err != nil || string(buf) != "in" {
		t.Fatalf("channel read failed: %v", err)
	}
	if _, err := channel.Write([]byte("out")); err != nil {
		t.Fatal(err)
	}
	buf = make([]byte, 3)
	if _, err := io.ReadFull(outputPeer, buf); err != nil || string(buf) != "out" {
		t.Fatalf("channel write failed: %v", err)
	}
	if err := channel.SetReadDeadline(time.Now().Add(20 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if _, err := channel.Read(buf); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("channel read did not time out: %v", err)
	}
}

func TestReadLabRequest(t *testing.T) {
	req := adapterprotocol.Request{Version: adapterprotocol.Version, RequestID: "test-request",
		ProfileID: "synthetic", ProcessorID: "synthetic", CredentialGeneration: "synthetic",
		DeadlineUnixMS: time.Now().Add(time.Minute).UnixMilli(), ModelPolicy: adapterprotocol.ModelAuto,
		UnknownProcessorPolicy: adapterprotocol.AllowUnknownProcessor, PayloadJSON: `{}`, MaxOutputBytes: 32}
	raw, err := adapterprotocol.EncodeRequest(req, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	var header [4]byte
	binary.BigEndian.PutUint32(header[:], uint32(len(raw)))
	got, err := readLabRequest(bytes.NewReader(append(header[:], raw...)))
	if err != nil || got != req {
		t.Fatalf("valid laboratory request rejected: %v", err)
	}
	for _, invalid := range [][]byte{nil, {0, 0, 0, 0}, {0, 0, 16, 1}, {0, 0, 0, 1}} {
		if _, err := readLabRequest(bytes.NewReader(invalid)); err == nil {
			t.Fatal("invalid laboratory request accepted")
		}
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
