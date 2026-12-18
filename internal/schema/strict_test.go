package schema

import (
	"strings"
	"testing"
)

type inner struct {
	Name string `json:"name"`
}

type doc struct {
	Title string  `json:"title"`
	Items []inner `json:"items"`
	Ptr   *inner  `json:"ptr,omitempty"`
}

func TestUnmarshalStrictAccepts(t *testing.T) {
	var d doc
	if err := UnmarshalStrict([]byte(`{"title":"x","items":[{"name":"a"}],"ptr":{"name":"b"}}`), DefaultLimits, &d); err != nil {
		t.Fatal(err)
	}
	if d.Title != "x" || d.Items[0].Name != "a" || d.Ptr.Name != "b" {
		t.Fatalf("decoded %+v", d)
	}
}

func TestUnmarshalStrictRejects(t *testing.T) {
	cases := map[string]string{
		"unknown field":        `{"title":"x","script":"alert(1)"}`,
		"case variant":         `{"Title":"x"}`,
		"mixed case variant":   `{"tItle":"x"}`,
		"duplicate key":        `{"title":"x","title":"y"}`,
		"duplicate fold key":   `{"title":"x","TITLE":"y"}`,
		"nested unknown":       `{"items":[{"name":"a","onclick":"x"}]}`,
		"trailing data":        `{"title":"x"} {"title":"y"}`,
		"wrong type":           `{"title":5}`,
		"malformed":            `{"title":`,
		"untyped where struct": `{"items":"abc"}`,
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			var d doc
			if err := UnmarshalStrict([]byte(in), DefaultLimits, &d); err == nil {
				t.Fatalf("accepted %s", in)
			}
		})
	}
}

func TestUnmarshalStrictLimits(t *testing.T) {
	deep := strings.Repeat(`{"ptr":`, 20) + `{}` + strings.Repeat(`}`, 20)
	var d doc
	if err := UnmarshalStrict([]byte(deep), DefaultLimits, &d); err == nil {
		t.Fatal("accepted excessive depth")
	}
	big := `{"title":"` + strings.Repeat("a", DefaultLimits.MaxBytes) + `"}`
	if err := UnmarshalStrict([]byte(big), DefaultLimits, &d); err == nil {
		t.Fatal("accepted oversize document")
	}
	many := `{"items":[` + strings.Repeat(`{"name":"a"},`, 5000) + `{"name":"a"}]}`
	if err := UnmarshalStrict([]byte(many), Limits{MaxBytes: 1 << 20, MaxDepth: 8, MaxTokens: 1000}, &d); err == nil {
		t.Fatal("accepted too many tokens")
	}
}

func TestText(t *testing.T) {
	bad := []string{"", "  ", "a\nb", "evil\u202Etxt", "x\u0000", "\u2066x", strings.Repeat("a", 65)}
	for _, s := range bad {
		if Text("t", s, 1, 64) == nil {
			t.Errorf("accepted %q", s)
		}
	}
	if err := Text("t", "Release watch · ✓", 1, 64); err != nil {
		t.Error(err)
	}
	if got := Sanitize("a\u202Eb\nc\x00d", 10); got != "ab cd" {
		t.Errorf("sanitize = %q", got)
	}
}

func TestIdent(t *testing.T) {
	for _, s := range []string{"a", "release-watch", "x1"} {
		if Ident("i", s) != nil {
			t.Errorf("rejected %q", s)
		}
	}
	for _, s := range []string{"", "A", "1a", "../etc", "a b", "a_b", strings.Repeat("a", 49)} {
		if Ident("i", s) == nil {
			t.Errorf("accepted %q", s)
		}
	}
}
