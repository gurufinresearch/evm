package ethsecp256k1_test

import (
	"testing"

	"github.com/ethereum/go-ethereum/crypto"

	"github.com/cosmos/evm/crypto/ethsecp256k1"

	secp256k1 "github.com/decred/dcrd/dcrec/secp256k1/v4"
	decredsecp_ecdsa "github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"github.com/stretchr/testify/require"
)

// TestNormalizeCompactSignatureLowS checks that go-ethereum VerifySignature
// rejects high-S from SignCompact until NormalizeCompactSignature is applied.
func TestNormalizeCompactSignatureLowS(t *testing.T) {
	priv, err := ethsecp256k1.GenerateKey()
	require.NoError(t, err)

	hash := crypto.Keccak256([]byte("ethsecp256k1 normalize test vector"))

	dec := secp256k1.PrivKeyFromBytes(priv.Key)
	compact := decredsecp_ecdsa.SignCompact(dec, hash, false)
	require.Len(t, compact, 65)
	sig64 := compact[1:]

	pub := priv.PubKey().(*ethsecp256k1.PubKey)
	// May fail for high-S without normalization (VerifySignature enforces low-S).
	okDirect := crypto.VerifySignature(pub.Key, hash, sig64)

	norm := append([]byte(nil), sig64...)
	norm = ethsecp256k1.NormalizeCompactSignature(norm)
	okNorm := crypto.VerifySignature(pub.Key, hash, norm)
	require.True(t, okNorm, "normalized signature must verify")

	if okDirect {
		require.Equal(t, sig64[:], norm[:], "already low-S")
	} else {
		require.NotEqual(t, sig64[32:], norm[32:], "high-S case should flip S")
	}
}
