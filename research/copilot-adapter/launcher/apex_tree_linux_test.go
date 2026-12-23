//go:build linux

package launcher

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"
)

func TestApexTreeCleanup(t *testing.T) {
	killed, reads := false, 0
	err := killAndWaitApexTree(context.Background(), func() error {
		killed = true
		return nil
	}, func() (string, error) {
		if !killed {
			t.Fatal("cgroup read before kill")
		}
		reads++
		if reads == 1 {
			return "populated 1\nfrozen 0\n", nil
		}
		return "populated 0\nfrozen 0\n", nil
	}, nil)
	if err != nil || reads != 2 {
		t.Fatalf("tree cleanup: reads=%d err=%v", reads, err)
	}
}

func TestApexTreeCleanupRejectsUnverifiableState(t *testing.T) {
	for _, events := range []string{"", "frozen 0\n", "populated 0\npopulated 1\n", "populated 2\n", "populated 0 extra\n"} {
		if _, err := parseApexTreePopulated(events); err == nil {
			t.Fatalf("invalid events accepted: %q", events)
		}
	}
	sentinel := errors.New("synthetic cgroup failure")
	if err := killAndWaitApexTree(context.Background(), func() error { return sentinel }, func() (string, error) {
		t.Fatal("events read after failed kill")
		return "", nil
	}, nil); !errors.Is(err, sentinel) {
		t.Fatalf("kill failure lost: %v", err)
	}
	if err := killAndWaitApexTree(context.Background(), func() error { return nil }, func() (string, error) {
		return "", sentinel
	}, nil); !errors.Is(err, sentinel) {
		t.Fatalf("events failure lost: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := killAndWaitApexTree(ctx, func() error { return nil }, func() (string, error) {
		return "populated 1\n", nil
	}, nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("populated cgroup accepted: %v", err)
	}

	dir, err := os.Open(".")
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	if err := KillApexCgroupTree(ctx, dir); err == nil {
		t.Fatal("non-cgroup filesystem accepted")
	}
}

func TestApexTreeCleanupRequiresPinnedRemovalEvidence(t *testing.T) {
	for _, test := range []struct {
		err     error
		removed bool
		wantErr bool
	}{
		{os.ErrNotExist, true, false},
		{os.ErrNotExist, false, true},
		{os.ErrPermission, true, true},
	} {
		err := killAndWaitApexTree(context.Background(), func() error { return nil },
			func() (string, error) { return "", test.err }, func() bool { return test.removed })
		if (err != nil) != test.wantErr {
			t.Fatalf("error %v with removed=%t: %v", test.err, test.removed, err)
		}
	}
	dir, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	if removedApexSystemdGroup(dir, "test.service") {
		t.Fatal("non-cgroup directory accepted")
	}
}
