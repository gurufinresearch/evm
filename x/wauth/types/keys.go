package types

import (
	sdk "github.com/cosmos/cosmos-sdk/types"
	"github.com/cosmos/cosmos-sdk/types/address"
)

const (
	// ModuleName is the canonical name of the wauth module.
	ModuleName = "wauth"

	// StoreKey is the module KV store key (not "transfer"; SDK forbids that prefix).
	StoreKey = "xferauth"

	// RouterKey is the message routing key.
	RouterKey = ModuleName

	// QuerierRoute is the querier route.
	QuerierRoute = ModuleName
)

// KV key layout (length-prefixed addr via address.MustLengthPrefix):
//   0x01 | 1B len | addr | 32B nonce  -> NonceRecord (primary)
//   0x02 | 8B prune unix BE | 1B len | addr | 32B nonce -> empty (prune index)
var (
	// KeyPrefixNonce is the primary nonce store prefix.
	KeyPrefixNonce = []byte{0x01}

	// KeyPrefixNonceByPruneAfter is the prune-time secondary index.
	KeyPrefixNonceByPruneAfter = []byte{0x02}

	// KeyPrefixParams is the prefix for module params.
	KeyPrefixParams = []byte{0x03}
)

// NonceKey returns the primary KVStore key for a consumed nonce.
//
//	0x01 | len(addr) | addr | nonce
func NonceKey(addr sdk.AccAddress, nonce Nonce) []byte {
	addrBz := address.MustLengthPrefix(addr)
	key := make([]byte, len(KeyPrefixNonce)+len(addrBz)+NonceSize)
	copy(key, KeyPrefixNonce)
	copy(key[len(KeyPrefixNonce):], addrBz)
	copy(key[len(KeyPrefixNonce)+len(addrBz):], nonce[:])
	return key
}

// NonceByAddressPrefix returns a prefix that iterates all nonces for one address.
//
//	0x01 | len(addr) | addr
func NonceByAddressPrefix(addr sdk.AccAddress) []byte {
	addrBz := address.MustLengthPrefix(addr)
	key := make([]byte, len(KeyPrefixNonce)+len(addrBz))
	copy(key, KeyPrefixNonce)
	copy(key[len(KeyPrefixNonce):], addrBz)
	return key
}

// NoncePruneKey is the prune index key: 0x02 | pruneAfter unix BE | addr | nonce.
func NoncePruneKey(pruneAfterUnix int64, addr sdk.AccAddress, nonce Nonce) []byte {
	addrBz := address.MustLengthPrefix(addr)
	key := make([]byte, len(KeyPrefixNonceByPruneAfter)+8+len(addrBz)+NonceSize)
	copy(key, KeyPrefixNonceByPruneAfter)
	putInt64BE(key[len(KeyPrefixNonceByPruneAfter):], pruneAfterUnix)
	copy(key[len(KeyPrefixNonceByPruneAfter)+8:], addrBz)
	copy(key[len(KeyPrefixNonceByPruneAfter)+8+len(addrBz):], nonce[:])
	return key
}

// NoncePruneUpperBound returns the exclusive end key for pruning up to upToUnix.
func NoncePruneUpperBound(upToUnix int64) []byte {
	// Exclusive: first kept key has pruneAfter == upToUnix+1.
	key := make([]byte, len(KeyPrefixNonceByPruneAfter)+8)
	copy(key, KeyPrefixNonceByPruneAfter)
	putInt64BE(key[len(KeyPrefixNonceByPruneAfter):], upToUnix+1)
	return key
}

// putInt64BE writes v into b[0:8] in big-endian byte order.
func putInt64BE(b []byte, v int64) {
	b[0] = byte(v >> 56)
	b[1] = byte(v >> 48)
	b[2] = byte(v >> 40)
	b[3] = byte(v >> 32)
	b[4] = byte(v >> 24)
	b[5] = byte(v >> 16)
	b[6] = byte(v >> 8)
	b[7] = byte(v)
}
