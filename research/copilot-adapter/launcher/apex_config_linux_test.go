//go:build linux

package launcher

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReadApexTrustedFileRejectsUntrustedPaths(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "config.json")
	if err := os.WriteFile(file, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(file, link); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"relative.json", file, link} {
		if _, err := ReadApexTrustedFile(path, 1024); err == nil {
			t.Fatalf("untrusted path accepted: %s", path)
		}
	}
	if _, err := ReadApexTrustedFile(file, 0); err == nil {
		t.Fatal("invalid limit accepted")
	}
}
