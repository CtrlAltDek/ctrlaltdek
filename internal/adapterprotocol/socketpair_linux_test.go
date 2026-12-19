//go:build linux

package adapterprotocol

import (
	"context"
	"net"
	"os"
	"os/exec"
	"testing"
	"time"
)

func TestPrivateSocketPairChild(t *testing.T) {
	if os.Getenv("CTRLALTDEK_CHANNEL_TEST_CHILD") != "1" {
		return
	}
	file := os.NewFile(3, "inherited-adapter-channel")
	conn, err := net.FileConn(file)
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if err := ServeOne(t.Context(), conn, func(_ context.Context, req Request) (Response, error) {
		return withResult(testResponse(req, OutcomeCompleted), `{"message":"child"}`), nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestPrivateSocketPairInheritedByOneChild(t *testing.T) {
	parent, child, err := NewPrivateSocketPair()
	if err != nil {
		t.Fatal(err)
	}
	defer parent.Close()
	defer child.Close()
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestPrivateSocketPairChild$")
	cmd.Env = []string{"CTRLALTDEK_CHANNEL_TEST_CHILD=1"}
	cmd.ExtraFiles = []*os.File{child}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	if err := child.Close(); err != nil {
		t.Fatal(err)
	}
	req := testRequest(time.Now())
	resp, exchangeErr := Exchange(t.Context(), parent, req)
	waitErr := cmd.Wait()
	if exchangeErr != nil || waitErr != nil || resp.ResultJSON != `{"message":"child"}` {
		t.Fatalf("private channel exchange failed: response=%+v exchange=%v child=%v", resp, exchangeErr, waitErr)
	}
}
