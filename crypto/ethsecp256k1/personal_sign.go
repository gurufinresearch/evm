package ethsecp256k1

import (
	"github.com/ethereum/go-ethereum/accounts"
	"github.com/ethereum/go-ethereum/crypto"
)

// PrepareCompactSignature returns a 64-byte R||S suitable for go-ethereum
// crypto.VerifySignature: optional 65-byte input is truncated to drop the
// recovery id (Ethereum order: R||S||V), then low-S normalization is applied.
func PrepareCompactSignature(sig []byte) []byte {
	out := append([]byte(nil), sig...)
	if len(out) == 65 {
		out = out[:64]
	}
	if len(out) != 64 {
		return out
	}
	return NormalizeCompactSignature(out)
}

// VerifyPersonalSign verifies an ECDSA signature produced by EIP-191
// personal_sign (same hash as go-ethereum accounts.TextHash).
//
// The wallet must sign exactly the 32-byte authorization digest (e.g.
// output of wauth/transferauth AuthorizationSignBytes) as the message body
// so that TextHash receives those 32 bytes (MetaMask: pass 0x-prefixed hex
// of the digest so it decodes to 32 bytes, not a UTF-8 hex string).
func VerifyPersonalSign(compressedPubKey, digest, sig []byte) bool {
	if len(digest) != 32 || len(compressedPubKey) != PubKeySize {
		return false
	}
	sig64 := PrepareCompactSignature(sig)
	if len(sig64) != 64 {
		return false
	}
	h := accounts.TextHash(digest)
	return crypto.VerifySignature(compressedPubKey, h, sig64)
}
