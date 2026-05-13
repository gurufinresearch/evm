package types

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/cosmos/cosmos-sdk/crypto/keys/secp256k1"
	sdk "github.com/cosmos/cosmos-sdk/types"
)

func TestAuthorizationSignBytesMemoExcluded(t *testing.T) {
	t.Parallel()
	from := sdk.AccAddress(secp256k1.GenPrivKey().PubKey().Address())
	to := sdk.AccAddress(secp256k1.GenPrivKey().PubKey().Address())
	nb := make([]byte, NonceSize)
	nb[0] = 1
	nonce, err := NonceFromBytes(nb)
	require.NoError(t, err)
	va := time.Unix(1000, 0).UTC()
	vb := time.Unix(2000, 0).UTC()
	coins := sdk.NewCoins(sdk.NewInt64Coin("stake", 1))

	a1 := NewAuthorization(from, to, coins, nonce, va, vb, "mychain", "memo-a")
	a2 := NewAuthorization(from, to, coins, nonce, va, vb, "mychain", "memo-b")

	d1, err := AuthorizationSignBytes(a1)
	require.NoError(t, err)
	d2, err := AuthorizationSignBytes(a2)
	require.NoError(t, err)
	require.Equal(t, d1, d2)

	signable := SignableAuthorization(a1)
	require.Empty(t, signable.Memo)
}

func TestAuthorizationSignBytesDifferentFields(t *testing.T) {
	t.Parallel()
	from := sdk.AccAddress(secp256k1.GenPrivKey().PubKey().Address())
	to := sdk.AccAddress(secp256k1.GenPrivKey().PubKey().Address())
	nb := make([]byte, NonceSize)
	nb[0] = 2
	nonce, err := NonceFromBytes(nb)
	require.NoError(t, err)
	va := time.Unix(1000, 0).UTC()
	vb := time.Unix(2000, 0).UTC()
	coins := sdk.NewCoins(sdk.NewInt64Coin("stake", 1))

	a1 := NewAuthorization(from, to, coins, nonce, va, vb, "c1", "")
	a2 := NewAuthorization(from, to, coins, nonce, va, vb, "c2", "")

	d1, err := AuthorizationSignBytes(a1)
	require.NoError(t, err)
	d2, err := AuthorizationSignBytes(a2)
	require.NoError(t, err)
	require.NotEqual(t, d1, d2)
}
