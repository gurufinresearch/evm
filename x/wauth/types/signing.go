package types

import (
	"crypto/sha256"
	"fmt"

	gogoproto "github.com/cosmos/gogoproto/proto"

	"github.com/cosmos/evm/crypto/ethsecp256k1"
)

// AuthorizationSignBytes returns the 32-byte digest signers sign for this module.
//
// Wire: sha256(gogoproto.Marshal(Authorization with Memo cleared)). Memo is
// cleared so relayers can set memo without invalidating the signature. Use
// gogoproto.Marshal (not google.golang.org/protobuf) because these types are
// gogoproto-generated.
//
// EIP-3009-style flow, not EIP-712 compatible: eth_secp256k1 verifies Keccak256(digest)
// or, for MetaMask personal_sign, EIP-191 TextHash over the same 32-byte digest.
// Match block timestamps to the serialized times (e.g. whole seconds if your tool
// only carries second precision).
func AuthorizationSignBytes(auth Authorization) ([]byte, error) {
	// Copy and clear Memo (no pointer fields to alias).
	payload := auth
	payload.Memo = ""

	bz, err := gogoproto.Marshal(&payload)
	if err != nil {
		return nil, fmt.Errorf("wauth: failed to marshal authorization signing payload: %w", err)
	}

	digest := sha256.Sum256(bz)
	return digest[:], nil
}

// SignableAuthorization returns auth with Memo cleared (bytes that get hashed).
func SignableAuthorization(auth Authorization) Authorization {
	payload := auth
	payload.Memo = ""
	return payload
}

// VerifyAuthorizationSignature checks sig over AuthorizationSignBytes(auth) for pub.
// For *ethsecp256k1.PubKey, tries native verify then personal_sign (VerifyPersonalSign).
func VerifyAuthorizationSignature(
	auth Authorization,
	sig []byte,
	pub interface{ VerifySignature(msg, sig []byte) bool },
) (bool, error) {
	digest, err := AuthorizationSignBytes(auth)
	if err != nil {
		return false, fmt.Errorf("wauth: failed to compute authorization digest: %w", err)
	}
	sigPrep := ethsecp256k1.PrepareCompactSignature(sig)
	if len(sigPrep) != 64 {
		return false, nil
	}
	if pub.VerifySignature(digest, sigPrep) {
		return true, nil
	}
	if ethPK, ok := pub.(*ethsecp256k1.PubKey); ok &&
		ethsecp256k1.VerifyPersonalSign(ethPK.Key, digest, sigPrep) {
		return true, nil
	}
	return false, nil
}
