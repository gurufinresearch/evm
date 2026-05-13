package types

import (
	"encoding/hex"
	"fmt"
	"strings"
)

const (
	NonceSize = 32
)

// Nonce is a 32-byte replay id per sender (fixed array for map keys and sizing).
type Nonce [NonceSize]byte

// String returns hex without 0x (events, queries, logs).
func (n Nonce) String() string {
	return hex.EncodeToString(n[:])
}

// Bytes returns a copy as []byte for storage APIs.
func (n Nonce) Bytes() []byte {
	b := make([]byte, NonceSize)
	copy(b, n[:])
	return b
}

// IsZero reports an all-zero nonce (invalid for auths).
func (n Nonce) IsZero() bool {
	for _, b := range n {
		if b != 0 {
			return false
		}
	}
	return true
}

// NonceFromBytes parses exactly NonceSize bytes.
func NonceFromBytes(b []byte) (Nonce, error) {
	if len(b) != NonceSize {
		return Nonce{}, fmt.Errorf(
			"nonce must be exactly %d bytes, got %d", NonceSize, len(b),
		)
	}
	var n Nonce
	copy(n[:], b)
	return n, nil
}

// MustNonceFromBytes panics if len(b) != NonceSize.
func MustNonceFromBytes(b []byte) Nonce {
	n, err := NonceFromBytes(b)
	if err != nil {
		panic(err)
	}
	return n
}

// NonceFromHex decodes hex (optional 0x) to a 32-byte nonce.
func NonceFromHex(s string) (Nonce, error) {
	s = strings.TrimPrefix(s, "0x")
	b, err := hex.DecodeString(s)
	if err != nil {
		return Nonce{}, fmt.Errorf("invalid nonce hex: %w", err)
	}
	return NonceFromBytes(b)
}
