package protocol

import (
	"bytes"
	"strings"
	"testing"
)

func TestCodec(t *testing.T) {
	c, err := New(strings.Repeat("ab", 32))
	if err != nil {
		t.Fatal(err)
	}
	in := []byte("ping")
	raw, err := c.Seal(TypeHello, in)
	if err != nil {
		t.Fatal(err)
	}
	typ, out, err := c.Open(raw)
	if err != nil || typ != TypeHello || !bytes.Equal(in, out) {
		t.Fatal("round trip failed", err)
	}
	raw[len(raw)-1] ^= 1
	if _, _, err = c.Open(raw); err == nil {
		t.Fatal("authentication failed to detect modification")
	}
}
