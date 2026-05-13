package types

import (
	"bytes"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestNonceFromBytes(t *testing.T) {
	t.Parallel()
	_, err := NonceFromBytes(nil)
	require.Error(t, err)

	_, err = NonceFromBytes(bytes.Repeat([]byte{1}, 31))
	require.Error(t, err)

	n, err := NonceFromBytes(bytes.Repeat([]byte{2}, 32))
	require.NoError(t, err)
	require.False(t, n.IsZero())
	require.Len(t, n.Bytes(), NonceSize)
	require.Equal(t, strings.Repeat("02", 32), n.String())
}

func TestNonceFromHex(t *testing.T) {
	t.Parallel()
	want := bytes.Repeat([]byte{0xab}, 32)
	n, err := NonceFromHex("0x" + strings.Repeat("ab", 32))
	require.NoError(t, err)
	require.Equal(t, want, n[:])

	_, err = NonceFromHex("zz")
	require.Error(t, err)
}

func TestNonceIsZero(t *testing.T) {
	t.Parallel()
	var z Nonce
	require.True(t, z.IsZero())

	n := MustNonceFromBytes(bytes.Repeat([]byte{1}, 32))
	require.False(t, n.IsZero())
}

func TestMustNonceFromBytesPanics(t *testing.T) {
	t.Parallel()
	require.Panics(t, func() { MustNonceFromBytes([]byte{1}) })
}
