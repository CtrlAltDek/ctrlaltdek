//go:build linux

package launcher

import (
	"os"
	"syscall"
	"testing"
	"time"
)

type syntheticFileInfo struct {
	name string
	mode os.FileMode
	uid  uint32
}

func (i syntheticFileInfo) Name() string       { return i.name }
func (i syntheticFileInfo) Size() int64        { return 0 }
func (i syntheticFileInfo) Mode() os.FileMode  { return i.mode }
func (i syntheticFileInfo) ModTime() time.Time { return time.Time{} }
func (i syntheticFileInfo) IsDir() bool        { return i.mode.IsDir() }
func (i syntheticFileInfo) Sys() any           { return &syscall.Stat_t{Uid: i.uid} }

func TestTrustedPathComponentsRejectMutableAncestors(t *testing.T) {
	tests := []struct {
		name string
		info os.FileInfo
		want bool
	}{
		{"root-owned protected directory", syntheticFileInfo{name: "usr", mode: os.ModeDir | 0755, uid: 0}, true},
		{"user-owned ancestor", syntheticFileInfo{name: "opt", mode: os.ModeDir | 0755, uid: 1000}, false},
		{"group-writable ancestor", syntheticFileInfo{name: "shared", mode: os.ModeDir | 0775, uid: 0}, false},
		{"world-writable ancestor", syntheticFileInfo{name: "tmp", mode: os.ModeDir | 01777, uid: 0}, false},
		{"symlink ancestor", syntheticFileInfo{name: "current", mode: os.ModeSymlink | 0777, uid: 0}, false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := checkTrustedComponent(test.info, test.info.Name(), 0, true)
			if (err == nil) != test.want {
				t.Fatalf("checkTrustedComponent() error = %v; want allowed=%v", err, test.want)
			}
		})
	}
}

func TestRootManifestRequiresPinnedAllowlistedEntrypoint(t *testing.T) {
	valid := []RootFile{
		{Path: "usr/bin/adapter", SHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Executable: true},
		{Path: "usr/lib/libc.so", SHA256: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"},
	}
	manifest, err := validateRootManifest(valid, "usr/bin/adapter")
	if err != nil {
		t.Fatalf("valid root manifest rejected: %v", err)
	}
	if len(manifest) != 2 {
		t.Fatalf("manifest entries = %d; want 2", len(manifest))
	}
	tests := []struct {
		name    string
		entries []RootFile
	}{
		{"missing entrypoint", valid[1:]},
		{"unpinned entrypoint", []RootFile{{Path: "usr/bin/adapter", SHA256: "", Executable: true}}},
		{"shell in executable allowlist", []RootFile{{Path: "bin/sh", SHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Executable: true}, valid[0]}},
		{"path traversal", []RootFile{{Path: "../adapter", SHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Executable: true}, valid[0]}},
		{"masked executable", []RootFile{{Path: "tmp/adapter", SHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Executable: true}, valid[0]}},
		{"duplicate path", []RootFile{valid[0], valid[0]}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := validateRootManifest(test.entries, "usr/bin/adapter"); err == nil {
				t.Fatal("invalid root manifest accepted")
			}
		})
	}
}
