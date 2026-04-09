package types

import (
	"encoding/hex"
	"fmt"
	"strings"
)

const (
	// NonceSize is the required byte length of a Nonce.
	NonceSize = 32
)

// Nonce is a 32-byte random value chosen by the sender off-chain.
// It is the replay-protection key for an Authorization: once a Nonce is
// consumed for a given sender address it is permanently marked used and
// cannot be submitted again within its valid window.
//
// Using a fixed-size array (not a slice) gives compile-time size enforcement
// and makes the type safe to use directly as a map key.
type Nonce [NonceSize]byte

// String returns the lowercase hex encoding without a 0x prefix.
// This format is used in events, query responses, and log output.
func (n Nonce) String() string {
	return hex.EncodeToString(n[:])
}

// Bytes returns a copy of the nonce as a byte slice.
// Use this when passing to KVStore methods that accept []byte.
func (n Nonce) Bytes() []byte {
	b := make([]byte, NonceSize)
	copy(b, n[:])
	return b
}

// IsZero returns true if every byte of the nonce is 0x00.
// A zero nonce is considered invalid — senders must use a CSPRNG.
func (n Nonce) IsZero() bool {
	for _, b := range n {
		if b != 0 {
			return false
		}
	}
	return true
}

// NonceFromBytes converts a []byte into a Nonce.
// Returns an error if b is not exactly NonceSize bytes.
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

// MustNonceFromBytes is like NonceFromBytes but panics on error.
// Use only in tests or genesis loading where an invalid nonce is a programmer error.
func MustNonceFromBytes(b []byte) Nonce {
	n, err := NonceFromBytes(b)
	if err != nil {
		panic(err)
	}
	return n
}

// NonceFromHex decodes a hex string (with or without 0x prefix) into a Nonce.
// Returns an error if the string is not valid hex or not 32 bytes when decoded.
func NonceFromHex(s string) (Nonce, error) {
	s = strings.TrimPrefix(s, "0x")
	b, err := hex.DecodeString(s)
	if err != nil {
		return Nonce{}, fmt.Errorf("invalid nonce hex: %w", err)
	}
	return NonceFromBytes(b)
}
