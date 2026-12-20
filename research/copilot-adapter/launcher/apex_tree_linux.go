//go:build linux

package launcher

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// KillApexCgroupTree kills all descendants and waits for populated=0. The
// caller must supply a pinned, exclusively owned service cgroup; filesystem
// type alone does not establish ownership. This never removes the directory.
func KillApexCgroupTree(ctx context.Context, group *os.File) error {
	if ctx == nil || group == nil {
		return errors.New("cgroup and cleanup context are required")
	}
	if _, ok := ctx.Deadline(); !ok {
		return errors.New("cgroup cleanup deadline is required")
	}
	fd, err := unix.FcntlInt(group.Fd(), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("pin cgroup for cleanup: %w", err)
	}
	pinned := os.NewFile(uintptr(fd), "apex-cleanup-cgroup")
	defer pinned.Close()
	var fs unix.Statfs_t
	if err := unix.Fstatfs(fd, &fs); err != nil || uint64(fs.Type) != uint64(unix.CGROUP2_SUPER_MAGIC) {
		return errors.New("cleanup cgroup v2 directory unavailable")
	}
	root, err := os.Open("/sys/fs/cgroup")
	if err != nil {
		return err
	}
	rootInfo, rootErr := root.Stat()
	groupInfo, groupErr := pinned.Stat()
	_ = root.Close()
	if rootErr != nil || groupErr != nil || !groupInfo.IsDir() || os.SameFile(rootInfo, groupInfo) {
		return errors.New("refusing to kill cgroup mount root or unverifiable cgroup")
	}
	return killAndWaitApexTree(ctx,
		func() error { return writeCgroupFile(fd, "cgroup.kill", "1") },
		func() (string, error) { return readCgroupFile(fd, "cgroup.events") }, nil)
}

func killAndWaitApexTree(ctx context.Context, kill func() error, events func() (string, error), removed func() bool) error {
	if ctx == nil || kill == nil || events == nil {
		return errors.New("cleanup operation unavailable")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := kill(); err != nil {
		return fmt.Errorf("kill cgroup tree: %w", err)
	}
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		value, err := events()
		if err != nil {
			if errors.Is(err, os.ErrNotExist) && removed != nil && removed() && ctx.Err() == nil {
				return nil
			}
			return fmt.Errorf("read cgroup events: %w", err)
		}
		populated, err := parseApexTreePopulated(value)
		if err != nil {
			return err
		}
		if !populated {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func parseApexTreePopulated(events string) (bool, error) {
	seen, populated := false, false
	for _, line := range strings.Split(events, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] != "populated" {
			continue
		}
		if seen || len(fields) != 2 || (fields[1] != "0" && fields[1] != "1") {
			return false, errors.New("invalid cgroup populated state")
		}
		seen = true
		populated = fields[1] == "1"
	}
	if !seen {
		return false, errors.New("cgroup populated state unavailable")
	}
	return populated, nil
}
