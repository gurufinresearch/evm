package ethsecp256k1_test

import (
	"testing"

	"github.com/ethereum/go-ethereum/accounts"
	"github.com/ethereum/go-ethereum/crypto"

	"github.com/cosmos/evm/crypto/ethsecp256k1"

	"github.com/stretchr/testify/require"
)

func TestVerifyPersonalSign_roundTrip(t *testing.T) {
	priv, err := ethsecp256k1.GenerateKey()
	require.NoError(t, err)

	digest := make([]byte, 32)
	for i := range digest {
		digest[i] = byte(i + 1)
	}

	ecdsaPriv, err := priv.ToECDSA()
	require.NoError(t, err)

	textHash := accounts.TextHash(digest)
	sig65, err := crypto.Sign(textHash, ecdsaPriv)
	require.NoError(t, err)
	require.Len(t, sig65, 65)

	pub := priv.PubKey().(*ethsecp256k1.PubKey)
	require.True(t, ethsecp256k1.VerifyPersonalSign(pub.Key, digest, sig65))
	require.True(t, ethsecp256k1.VerifyPersonalSign(pub.Key, digest, sig65[:64]))
}

func TestVerifyPersonalSign_rejectsWrongDigest(t *testing.T) {
	priv, err := ethsecp256k1.GenerateKey()
	require.NoError(t, err)
	pub := priv.PubKey().(*ethsecp256k1.PubKey)

	digest := make([]byte, 32)
	digest[0] = 1
	ecdsaPriv, _ := priv.ToECDSA()
	sig65, _ := crypto.Sign(accounts.TextHash(digest), ecdsaPriv)

	wrong := append([]byte(nil), digest...)
	wrong[0] = 2
	require.False(t, ethsecp256k1.VerifyPersonalSign(pub.Key, wrong, sig65))
}
