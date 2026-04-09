package types

import (
	sdk "github.com/cosmos/cosmos-sdk/types"
	"github.com/cosmos/cosmos-sdk/types/address"
)

const (
	// ModuleName is the canonical name of the wauth module.
	ModuleName = "wauth"

	// StoreKey is the KVStore key for the module's state.
	// Must differ from ModuleName: ibctransfertypes.StoreKey is "transfer", and the SDK
	// rejects any other key that has "transfer" as a string prefix (see store/types.assertNoCommonPrefix).
	StoreKey = "xferauth"

	// RouterKey is the message routing key.
	RouterKey = ModuleName

	// QuerierRoute is the querier route.
	QuerierRoute = ModuleName
)

// KVStore key prefixes.
//
// Layout:
//
//	0x01 | addrLen (1 byte) | addr (addrLen bytes) | nonce (32 bytes)
//	     → NonceRecord (primary key — used for Has/Set/Delete on submission)
//
//	0x02 | pruneAfterBE (8 bytes, big-endian unix seconds)
//	     | addrLen (1 byte) | addr (addrLen bytes) | nonce (32 bytes)
//	     → []byte{} (secondary index — used by EndBlocker range scan)
//
// Using a length-prefixed address (address.MustLengthPrefix) keeps the key
// unambiguous for variable-length bech32 addresses without a separator byte
// that could itself appear in an address.
var (
	// KeyPrefixNonce is the primary nonce store prefix.
	KeyPrefixNonce = []byte{0x01}

	// KeyPrefixNonceByPruneAfter is the secondary index prefix for EndBlocker pruning.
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

// NoncePruneKey returns the secondary index key for the EndBlocker pruner.
//
//	0x02 | pruneAfterBE (8 bytes) | len(addr) | addr | nonce
//
// Big-endian timestamp ensures lexicographic order == chronological order,
// so a prefix iterator up to the current block time yields all prunable records.
func NoncePruneKey(pruneAfterUnix int64, addr sdk.AccAddress, nonce Nonce) []byte {
	addrBz := address.MustLengthPrefix(addr)
	key := make([]byte, len(KeyPrefixNonceByPruneAfter)+8+len(addrBz)+NonceSize)
	copy(key, KeyPrefixNonceByPruneAfter)
	putInt64BE(key[len(KeyPrefixNonceByPruneAfter):], pruneAfterUnix)
	copy(key[len(KeyPrefixNonceByPruneAfter)+8:], addrBz)
	copy(key[len(KeyPrefixNonceByPruneAfter)+8+len(addrBz):], nonce[:])
	return key
}

// NoncePrunePrefix returns a prefix that iterates all prune-index entries
// whose pruneAfter <= upToUnix (i.e. all records safe to delete).
//
// Because keys are big-endian-sorted by timestamp, a standard prefix iterator
// from KeyPrefixNonceByPruneAfter up to NoncePruneUpperBound(upToUnix)
// yields exactly the prunable set.
func NoncePruneUpperBound(upToUnix int64) []byte {
	// upper bound is exclusive: pruneAfter == upToUnix+1 is the first key to keep.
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
