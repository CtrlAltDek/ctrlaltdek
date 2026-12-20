package broker

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
)

func TestAdapterRequestIDRequires128RandomBits(t *testing.T) {
	id, err := newAdapterRequestID(bytes.NewReader(bytes.Repeat([]byte{0xab}, 16)))
	if err != nil || id != "adapter-"+strings.Repeat("ab", 16) {
		t.Fatalf("incorrect CSPRNG identifier encoding: %q %v", id, err)
	}
	for _, n := range []int{0, 6, 15} {
		id, err := newAdapterRequestID(bytes.NewReader(make([]byte, n)))
		if id != "" || (!errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF)) {
			t.Fatalf("partial randomness accepted: %q %v", id, err)
		}
	}
}
