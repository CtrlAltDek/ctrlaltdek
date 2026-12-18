// Package schema provides strict, bounded decoding for untrusted JSON documents.
//
// encoding/json alone accepts duplicate keys (last wins), case-insensitive field
// names and unbounded nesting. Untrusted inputs (agent output, browser requests,
// collector payloads) must be unambiguous, so DecodeStrict first parses the
// document into a generic tree, enforcing size, depth, token and duplicate-key
// limits, then checks every object key against the exact JSON field names of the
// destination type before decoding.
package schema

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"
)

// Limits bound an untrusted document.
type Limits struct {
	MaxBytes  int
	MaxDepth  int
	MaxTokens int
}

// DefaultLimits suits browser and agent requests.
var DefaultLimits = Limits{MaxBytes: 64 << 10, MaxDepth: 8, MaxTokens: 8192}

// Error is a validation error safe to show to an operator.
type Error struct {
	Path string
	Msg  string
}

func (e *Error) Error() string {
	if e.Path == "" {
		return e.Msg
	}
	return e.Path + ": " + e.Msg
}

// Errf builds an Error.
func Errf(path, format string, args ...any) error {
	return &Error{Path: path, Msg: fmt.Sprintf(format, args...)}
}

// IsValidation reports whether err is a schema validation error.
func IsValidation(err error) bool {
	var e *Error
	return errors.As(err, &e)
}

// DecodeStrict reads one JSON value from r into v.
func DecodeStrict(r io.Reader, lim Limits, v any) error {
	data, err := io.ReadAll(io.LimitReader(r, int64(lim.MaxBytes)+1))
	if err != nil {
		return Errf("", "unreadable body")
	}
	return UnmarshalStrict(data, lim, v)
}

// UnmarshalStrict decodes data into v with strict checks.
func UnmarshalStrict(data []byte, lim Limits, v any) error {
	if len(data) > lim.MaxBytes {
		return Errf("", "document exceeds %d bytes", lim.MaxBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	tokens := 0
	tree, err := parseValue(dec, 0, lim, &tokens, "$")
	if err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return Errf("", "unexpected trailing data")
	}
	t := reflect.TypeOf(v)
	if t.Kind() != reflect.Pointer {
		return errors.New("schema: destination must be a pointer")
	}
	if err := checkKeys(tree, t.Elem(), "$"); err != nil {
		return err
	}
	d2 := json.NewDecoder(bytes.NewReader(data))
	d2.DisallowUnknownFields()
	if err := d2.Decode(v); err != nil {
		var ute *json.UnmarshalTypeError
		if errors.As(err, &ute) {
			return Errf("$."+ute.Field, "wrong type (expected %s)", ute.Type)
		}
		return Errf("", "invalid document")
	}
	return nil
}

func parseValue(dec *json.Decoder, depth int, lim Limits, tokens *int, path string) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, Errf(path, "malformed JSON")
	}
	*tokens++
	if *tokens > lim.MaxTokens {
		return nil, Errf(path, "too many elements")
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return tok, nil
	}
	if depth+1 > lim.MaxDepth {
		return nil, Errf(path, "nesting exceeds depth %d", lim.MaxDepth)
	}
	switch delim {
	case '{':
		obj := map[string]any{}
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return nil, Errf(path, "malformed object")
			}
			key, ok := kt.(string)
			if !ok {
				return nil, Errf(path, "malformed object key")
			}
			for existing := range obj {
				if strings.EqualFold(existing, key) {
					return nil, Errf(path, "duplicate key %q", key)
				}
			}
			val, err := parseValue(dec, depth+1, lim, tokens, path+"."+key)
			if err != nil {
				return nil, err
			}
			obj[key] = val
		}
		if _, err := dec.Token(); err != nil {
			return nil, Errf(path, "malformed object")
		}
		return obj, nil
	case '[':
		var arr []any
		for dec.More() {
			val, err := parseValue(dec, depth+1, lim, tokens, fmt.Sprintf("%s[%d]", path, len(arr)))
			if err != nil {
				return nil, err
			}
			arr = append(arr, val)
		}
		if _, err := dec.Token(); err != nil {
			return nil, Errf(path, "malformed array")
		}
		return arr, nil
	}
	return nil, Errf(path, "malformed JSON")
}

// checkKeys verifies object keys exactly match JSON field names of t.
func checkKeys(node any, t reflect.Type, path string) error {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	switch n := node.(type) {
	case map[string]any:
		switch t.Kind() {
		case reflect.Struct:
			fields := jsonFields(t)
			for k, v := range n {
				ft, ok := fields[k]
				if !ok {
					return Errf(path, "unknown field %q", k)
				}
				if err := checkKeys(v, ft, path+"."+k); err != nil {
					return err
				}
			}
		case reflect.Map:
			for k, v := range n {
				if err := checkKeys(v, t.Elem(), path+"."+k); err != nil {
					return err
				}
			}
		case reflect.Interface:
			return Errf(path, "untyped object not permitted")
		default:
			return Errf(path, "unexpected object")
		}
	case []any:
		if t.Kind() != reflect.Slice && t.Kind() != reflect.Array {
			return Errf(path, "unexpected array")
		}
		for i, v := range n {
			if err := checkKeys(v, t.Elem(), fmt.Sprintf("%s[%d]", path, i)); err != nil {
				return err
			}
		}
	}
	return nil
}

func jsonFields(t reflect.Type) map[string]reflect.Type {
	out := map[string]reflect.Type{}
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		if !f.IsExported() {
			continue
		}
		tag := f.Tag.Get("json")
		if tag == "-" {
			continue
		}
		name := strings.Split(tag, ",")[0]
		if f.Anonymous && name == "" {
			ft := f.Type
			if ft.Kind() == reflect.Pointer {
				ft = ft.Elem()
			}
			for k, v := range jsonFields(ft) {
				out[k] = v
			}
			continue
		}
		if name == "" {
			name = f.Name
		}
		out[name] = f.Type
	}
	return out
}
