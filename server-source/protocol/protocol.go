package protocol

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
)

const (
	TypeHello  byte = 1
	TypePong   byte = 2
	TypeData   byte = 3
	HeaderSize      = 4 + 1 + 12
	MaxPlain        = 1500
)

var magic = []byte("JSU2")

type Codec struct{ aead cipher.AEAD }

func New(secretHex string) (*Codec, error) {
	secret, err := hex.DecodeString(secretHex)
	if err != nil || len(secret) != 32 {
		return nil, errors.New("key must be 64 hexadecimal characters")
	}
	key := sha256.Sum256(append([]byte("JOLY-Orange-Win-V2:"), secret...))
	b, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	a, err := cipher.NewGCM(b)
	if err != nil {
		return nil, err
	}
	return &Codec{a}, nil
}
func (c *Codec) Seal(typ byte, p []byte) ([]byte, error) {
	if len(p) > MaxPlain {
		return nil, errors.New("packet too large")
	}
	out := make([]byte, HeaderSize, HeaderSize+len(p)+c.aead.Overhead())
	copy(out, magic)
	out[4] = typ
	if _, err := io.ReadFull(rand.Reader, out[5:17]); err != nil {
		return nil, err
	}
	out = c.aead.Seal(out, out[5:17], p, out[:5])
	return out, nil
}
func (c *Codec) Open(raw []byte) (byte, []byte, error) {
	if len(raw) < HeaderSize+c.aead.Overhead() || len(raw) > HeaderSize+c.aead.Overhead()+MaxPlain || string(raw[:4]) != "JSU2" {
		return 0, nil, errors.New("invalid envelope")
	}
	p, err := c.aead.Open(nil, raw[5:17], raw[17:], raw[:5])
	if err != nil {
		return 0, nil, err
	}
	return raw[4], p, nil
}
func ValidIPv4(p []byte) bool {
	if len(p) < 20 || p[0]>>4 != 4 {
		return false
	}
	ihl := int(p[0]&15) * 4
	if ihl < 20 || ihl > len(p) {
		return false
	}
	total := int(p[2])<<8 | int(p[3])
	return total >= ihl && total == len(p)
}
