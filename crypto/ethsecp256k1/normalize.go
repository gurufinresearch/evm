package ethsecp256k1

import (
	secp256k1 "github.com/decred/dcrd/dcrec/secp256k1/v4"
)

// NormalizeCompactSignature enforces low-S on a 64-byte ECDSA signature (R || S).
//
// go-ethereum's crypto.VerifySignature (used by PubKey.VerifySignature for the
// secp256k1 path) rejects "malleable" signatures whose S component is above half
// the curve order (EIP-2). Signers that use btcd/decred SignCompact must apply
// this normalization so signatures are accepted on-chain.
func NormalizeCompactSignature(sig []byte) []byte {
	if len(sig) != 64 {
		return sig
	}
	var s secp256k1.ModNScalar
	if s.SetByteSlice(sig[32:64]) {
		return sig
	}
	if !s.IsOverHalfOrder() {
		return sig
	}
	s.Negate()
	var out [32]byte
	s.PutBytes(&out)
	copy(sig[32:64], out[:])
	return sig
}
