// apex-probe is an offline laboratory driver, not a production adapter.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/research/copilot-adapter/adapter"
	copilot "github.com/microsoft/copilot-sdk/go/v2"
)

type denyTransport struct{}

func (denyTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("offline laboratory transport")
}

func main() {
	os.Clearenv()
	if os.Geteuid() == 0 {
		fmt.Fprintln(os.Stderr, "probe requires an unprivileged sandbox")
		os.Exit(1)
	}
	dir, err := os.MkdirTemp("/run", "cad-apex-")
	if err != nil {
		fmt.Fprintln(os.Stderr, "private state unavailable")
		os.Exit(1)
	}
	defer os.RemoveAll(dir)
	opts, err := adapter.SyntheticOptions(dir, denyTransport{})
	if err != nil {
		fmt.Fprintln(os.Stderr, "synthetic options unavailable")
		os.Exit(1)
	}
	opts.Runtime = copilot.SpawnedStdioConnection{
		Path: "/opt/ctrlaltdek/exec-guard", BaseDirectory: dir, WorkingDirectory: dir,
		Env: []string{"HOME=" + dir, "XDG_CONFIG_HOME=" + dir, "XDG_CACHE_HOME=" + dir, "XDG_DATA_HOME=" + dir,
			"COPILOT_PKG_CACHE_HOME=/opt/ctrlaltdek/cache"},
	}
	fmt.Println("ready-for-independent-inspection")
	var signal [1]byte
	if _, err := io.ReadFull(os.Stdin, signal[:]); err != nil || signal[0] != 's' {
		fmt.Fprintln(os.Stderr, "inspection authorization unavailable")
		os.Exit(1)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	client := copilot.NewClient(opts)
	if err := client.Start(ctx); err != nil {
		client.ForceStop()
		fmt.Println("runtime-start-failed")
		os.Exit(1)
	}
	fmt.Println("runtime-started")
	if err := client.Stop(); err != nil {
		client.ForceStop()
		fmt.Println("runtime-stop-failed")
		os.Exit(1)
	}
	fmt.Println("runtime-stopped")
}
