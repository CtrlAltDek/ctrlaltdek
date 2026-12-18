package web

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func readStatic(t *testing.T, name string) []byte {
	t.Helper()
	b, err := fs.ReadFile(Static(), name)
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	return b
}

var (
	scriptTag   = regexp.MustCompile(`(?is)<script([^>]*)>(.*?)</script>`)
	inlineCheck = map[string]*regexp.Regexp{
		"style element":  regexp.MustCompile(`(?i)<style[\s>]`),
		"style attr":     regexp.MustCompile(`(?i)\sstyle\s*=`),
		"event handler":  regexp.MustCompile(`(?i)\son[a-z]+\s*=`),
		"javascript url": regexp.MustCompile(`(?i)javascript:`),
	}
)

func inlineViolations(html string) []string {
	var out []string
	for _, m := range scriptTag.FindAllStringSubmatch(html, -1) {
		if strings.TrimSpace(m[2]) != "" {
			out = append(out, "inline script")
		}
		if !strings.Contains(m[1], `src="/assets/`) {
			out = append(out, "script without same-origin src")
		}
	}
	for name, re := range inlineCheck {
		if re.MatchString(html) {
			out = append(out, name)
		}
	}
	return out
}

// The CSP forbids inline script and style; the client must not depend on them.
func TestIndexHasNoInlineScriptOrStyle(t *testing.T) {
	if v := inlineViolations(string(readStatic(t, "index.html"))); len(v) > 0 {
		t.Errorf("index.html violations: %v", v)
	}
	bad := `<script>alert(1)</script><script src="https://x.example/a.js"></script><div style="x" onclick="y"><a href="javascript:z"><style>`
	if got := inlineViolations(bad); len(got) != 7 {
		t.Errorf("detector found %v, want 7 violations", got)
	}
}

// Static assets must not reference third-party origins or use HTML-injection sinks.
func TestAssetsAreSelfContained(t *testing.T) {
	external := regexp.MustCompile(`(?i)(?:src|href|url\()\s*=?\s*["']?(?:https?:)?//`)
	sinks := regexp.MustCompile(`\.(?:innerHTML|outerHTML|insertAdjacentHTML)\b|document\.write|\beval\(|new Function\(|setAttribute\(\s*["']style`)
	err := fs.WalkDir(Static(), ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		ext := filepath.Ext(p)
		if ext != ".html" && ext != ".js" && ext != ".css" {
			return nil
		}
		b := readStatic(t, p)
		if loc := external.FindIndex(b); loc != nil {
			t.Errorf("%s references an external origin near %q", p, b[loc[0]:min(loc[1]+40, len(b))])
		}
		if ext == ".js" {
			if loc := sinks.FindIndex(b); loc != nil {
				t.Errorf("%s uses a forbidden sink near %q", p, b[loc[0]:min(loc[1]+40, len(b))])
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// Brand assets served to the browser must be unmodified copies of branding/.
func TestBrandAssetsMatchApprovedFiles(t *testing.T) {
	for _, name := range []string{"logo.svg", "logo-dark.svg", "app-icon.svg", "wordmark.svg", "tokens.css"} {
		want, err := os.ReadFile(filepath.Join("..", "branding", name))
		if err != nil {
			t.Fatal(err)
		}
		if got := readStatic(t, "assets/brand/"+name); !bytes.Equal(got, want) {
			t.Errorf("assets/brand/%s differs from branding/%s", name, name)
		}
	}
}

// Fonts are pinned to the official OFL releases recorded in THIRD_PARTY_NOTICES.md.
func TestFontChecksums(t *testing.T) {
	want := map[string]string{
		"assets/fonts/SpaceGrotesk-Variable.woff2": "8e085aa438094f11487a836652edd5c054fa6a96f63fc7c282105ee3a4b08c07",
		"assets/fonts/IBMPlexMono-Regular.woff2":   "ba204497f16b6d334cee9d1e963a831b73e3a56e1d6300a8489d18df7214b350",
		"assets/fonts/IBMPlexMono-Medium.woff2":    "33faf307fa6031fb4062276d7320a6d632de890cbb347576fd80cfa01077bc25",
	}
	for name, sum := range want {
		h := sha256.Sum256(readStatic(t, name))
		if got := hex.EncodeToString(h[:]); got != sum {
			t.Errorf("%s sha256 %s, want %s", name, got, sum)
		}
	}
	for _, lic := range []string{"assets/fonts/SpaceGrotesk-OFL.txt", "assets/fonts/IBMPlexMono-OFL.txt"} {
		if !bytes.Contains(readStatic(t, lic), []byte("SIL OPEN FONT LICENSE Version 1.1")) {
			t.Errorf("%s is not the OFL 1.1 text", lic)
		}
	}
}
