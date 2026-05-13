package types

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"

	sdk "github.com/cosmos/cosmos-sdk/types"
)

func TestNonceKeyLayout(t *testing.T) {
	t.Parallel()
	addr := sdk.AccAddress(bytes.Repeat([]byte{7}, 20))
	var nonce Nonce
	copy(nonce[:], bytes.Repeat([]byte{8}, 32))

	key := NonceKey(addr, nonce)
	require.True(t, bytes.HasPrefix(key, KeyPrefixNonce))
	require.True(t, bytes.HasSuffix(key, nonce[:]))

	prefix := NonceByAddressPrefix(addr)
	require.True(t, bytes.HasPrefix(key, prefix))
	require.Less(t, len(prefix), len(key))
}

func TestNoncePruneKeyAndUpperBound(t *testing.T) {
	t.Parallel()
	addr := sdk.AccAddress(bytes.Repeat([]byte{3}, 20))
	var nonce Nonce
	copy(nonce[:], bytes.Repeat([]byte{4}, 32))
	pruneUnix := int64(1700000000)

	pk := NoncePruneKey(pruneUnix, addr, nonce)
	require.True(t, bytes.HasPrefix(pk, KeyPrefixNonceByPruneAfter))
	require.True(t, bytes.HasSuffix(pk, nonce[:]))

	ub := NoncePruneUpperBound(pruneUnix)
	require.Len(t, ub, len(KeyPrefixNonceByPruneAfter)+8)
	require.True(t, bytes.HasPrefix(ub, KeyPrefixNonceByPruneAfter))
}
