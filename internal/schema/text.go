package schema

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

var identRe = regexp.MustCompile(`^[a-z][a-z0-9-]{0,47}$`)

// Ident validates a lowercase identifier (view, column, source IDs).
func Ident(path, s string) error {
	if !identRe.MatchString(s) {
		return Errf(path, "must match %s", identRe.String())
	}
	return nil
}

// Text validates single-line display text: valid UTF-8, bounded length, no
// control characters and no bidirectional override/isolate characters that
// could be used to spoof trusted UI.
func Text(path, s string, min, max int) error {
	if !utf8.ValidString(s) {
		return Errf(path, "invalid UTF-8")
	}
	n := utf8.RuneCountInString(s)
	if n < min || n > max {
		return Errf(path, "length must be %d-%d characters", min, max)
	}
	for _, r := range s {
		if unicode.IsControl(r) || isBidiControl(r) || r == '\u2028' || r == '\u2029' {
			return Errf(path, "contains a control or bidirectional formatting character")
		}
	}
	if min > 0 && strings.TrimSpace(s) == "" {
		return Errf(path, "must not be blank")
	}
	return nil
}

// MultilineText allows newlines and tabs but otherwise matches Text.
func MultilineText(path, s string, min, max int) error {
	if !utf8.ValidString(s) {
		return Errf(path, "invalid UTF-8")
	}
	n := utf8.RuneCountInString(s)
	if n < min || n > max {
		return Errf(path, "length must be %d-%d characters", min, max)
	}
	for _, r := range s {
		if r == '\n' || r == '\t' {
			continue
		}
		if unicode.IsControl(r) || isBidiControl(r) {
			return Errf(path, "contains a control or bidirectional formatting character")
		}
	}
	return nil
}

// Sanitize coerces untrusted collector text into a safe bounded single line.
func Sanitize(s string, max int) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	var b strings.Builder
	n := 0
	for _, r := range s {
		if n >= max {
			b.WriteRune('…')
			break
		}
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			b.WriteRune(' ')
		case unicode.IsControl(r) || isBidiControl(r):
			continue
		default:
			b.WriteRune(r)
		}
		n++
	}
	return strings.TrimSpace(b.String())
}

func isBidiControl(r rune) bool {
	return (r >= '\u202A' && r <= '\u202E') || (r >= '\u2066' && r <= '\u2069') || r == '\u200E' || r == '\u200F' || r == '\u061C'
}

// OneOf validates membership in a closed set.
func OneOf(path, s string, allowed ...string) error {
	for _, a := range allowed {
		if s == a {
			return nil
		}
	}
	return Errf(path, "must be one of %s", strings.Join(allowed, ", "))
}
