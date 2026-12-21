//go:build linux

package main

import (
	"context"
	"testing"

	"github.com/ctrlaltdek/ctrlaltdek/research/copilot-adapter/launcher"
	"golang.org/x/sys/unix"
)

func TestManagerRejectsUnboundCommands(t *testing.T) {
	peer := &unix.Ucred{Pid: 1234, Uid: 1001}
	for _, req := range []launcher.ApexManagerRequest{
		{Operation: "ctl", Unit: "ssh.service", Args: []string{"stop", "ssh.service"}},
		{Operation: "run", Unit: "ctrlaltdek-apex-0123456789abcdef0123456789abcdef.service", Args: []string{"/bin/sh"}},
		{Operation: "inspect", Unit: "ssh.service", PID: 1234, UID: 1001},
		{Operation: "other", Unit: "ctrlaltdek-apex-0123456789abcdef0123456789abcdef.service"},
	} {
		if _, err := execute(context.Background(), managerConfig{}, launcher.ApexSystemdConfig{}, peer, req); err == nil {
			t.Fatalf("unbound %s command accepted", req.Operation)
		}
	}
}

func TestManagerServiceName(t *testing.T) {
	for _, value := range []string{"", "-evil.service", "ssh.service\nother", "../ssh.service", "test@x.service"} {
		if validServiceName(value) {
			t.Fatalf("invalid service name %q accepted", value)
		}
	}
	if !validServiceName("ctrlaltdek-apex-live.service") {
		t.Fatal("configured broker service rejected")
	}
}
