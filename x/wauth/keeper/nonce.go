package keeper

import (
	"context"
	"fmt"
	"time"

	storetypes "cosmossdk.io/store/types"
	sdk "github.com/cosmos/cosmos-sdk/types"

	"github.com/cosmos/evm/x/wauth/types"
)

// ── Primary index: Has / Get / Set / Delete ───────────────────────────────────

// HasNonce returns true if the (addr, nonce) pair has already been consumed.
// This is the O(1) replay-protection check that runs on every message submission.
func (k Keeper) HasNonce(ctx context.Context, addr sdk.AccAddress, nonce types.Nonce) bool {
	return k.store(ctx).Has(types.NonceKey(addr, nonce))
}

// GetNonceRecord retrieves the NonceRecord for a consumed (addr, nonce) pair.
// Returns (record, true) if found, (zero, false) if not.
func (k Keeper) GetNonceRecord(
	ctx context.Context,
	addr sdk.AccAddress,
	nonce types.Nonce,
) (types.NonceRecord, bool) {
	bz := k.store(ctx).Get(types.NonceKey(addr, nonce))
	if bz == nil {
		return types.NonceRecord{}, false
	}
	var record types.NonceRecord
	k.cdc.MustUnmarshal(bz, &record)
	return record, true
}

// SetNonceRecord writes both the primary record and the prune-index entry
// in a single logical operation.
//
// This must be called after a successful bank.SendCoins or a CancelAuthorization,
// never before — the write is the commitment that prevents replay.
//
// pruneAfter is computed by the caller as:
//
//	valid_before + Params.NoncePruneGracePeriodSeconds
func (k Keeper) SetNonceRecord(
	ctx context.Context,
	addr sdk.AccAddress,
	nonce types.Nonce,
	record types.NonceRecord,
) {
	store := k.store(ctx)

	// Primary: addr+nonce → record
	bz := k.cdc.MustMarshal(&record)
	store.Set(types.NonceKey(addr, nonce), bz)

	// Prune index: pruneAfter+addr+nonce → empty sentinel
	pruneKey := types.NoncePruneKey(record.PruneAfter.Unix(), addr, nonce)
	store.Set(pruneKey, []byte{})
}

// DeleteNonceRecord removes both the primary record and the prune-index entry.
// Only called by PruneExpiredNonces — never call directly from MsgServer.
func (k Keeper) DeleteNonceRecord(
	ctx context.Context,
	addr sdk.AccAddress,
	nonce types.Nonce,
	pruneAfterUnix int64,
) {
	store := k.store(ctx)
	store.Delete(types.NonceKey(addr, nonce))
	store.Delete(types.NoncePruneKey(pruneAfterUnix, addr, nonce))
}

// ── Iteration ─────────────────────────────────────────────────────────────────

// IterateNonceRecordsByAddress iterates all NonceRecords for a given address
// in ascending nonce order. The callback receives each NonceRecord; returning
// true stops iteration.
func (k Keeper) IterateNonceRecordsByAddress(
	ctx context.Context,
	addr sdk.AccAddress,
	cb func(record types.NonceRecord) bool,
) {
	store := k.store(ctx)
	prefix := types.NonceByAddressPrefix(addr)
	iter := storetypes.KVStorePrefixIterator(store, prefix)
	defer iter.Close()

	for ; iter.Valid(); iter.Next() {
		var record types.NonceRecord
		k.cdc.MustUnmarshal(iter.Value(), &record)
		if cb(record) {
			break
		}
	}
}

// IterateAllNonceRecords iterates every NonceRecord in the store in
// primary-key order. Used by ExportGenesis.
func (k Keeper) IterateAllNonceRecords(
	ctx context.Context,
	cb func(record types.NonceRecord) bool,
) {
	store := k.store(ctx)
	iter := storetypes.KVStorePrefixIterator(store, types.KeyPrefixNonce)
	defer iter.Close()

	for ; iter.Valid(); iter.Next() {
		var record types.NonceRecord
		k.cdc.MustUnmarshal(iter.Value(), &record)
		if cb(record) {
			break
		}
	}
}

// ── EndBlocker pruning ────────────────────────────────────────────────────────

// PruneExpiredNonces deletes all NonceRecords whose prune_after timestamp is
// <= blockTime. Uses the secondary prune-index for an O(prunable) scan with
// no full-store traversal.
func (k Keeper) PruneExpiredNonces(ctx context.Context) int {
	sdkCtx := sdk.UnwrapSDKContext(ctx)
	blockTime := sdkCtx.BlockTime()
	store := k.store(ctx)

	// Range: [KeyPrefixNonceByPruneAfter, NoncePruneUpperBound(blockTime.Unix()))
	// All keys in this range have pruneAfter <= blockTime — safe to delete.
	start := types.KeyPrefixNonceByPruneAfter
	end := types.NoncePruneUpperBound(blockTime.Unix())

	iter := store.Iterator(start, end)
	defer iter.Close()

	// Collect keys first to avoid mutating the store during iteration.
	type pruneTarget struct {
		addr           sdk.AccAddress
		nonce          types.Nonce
		pruneAfterUnix int64
	}
	var targets []pruneTarget

	for ; iter.Valid(); iter.Next() {
		addr, nonce, pruneAfterUnix, err := parsePruneIndexKey(iter.Key())
		if err != nil {
			k.Logger(ctx).Error("wauth: malformed prune index key — skipping",
				"key", iter.Key(), "err", err)
			continue
		}
		targets = append(targets, pruneTarget{addr, nonce, pruneAfterUnix})
	}

	for _, t := range targets {
		k.DeleteNonceRecord(ctx, t.addr, t.nonce, t.pruneAfterUnix)
	}

	if len(targets) > 0 {
		k.Logger(ctx).Debug("wauth: pruned expired nonce records",
			"count", len(targets), "block_time", blockTime.Format(time.RFC3339))
	}

	return len(targets)
}

// parsePruneIndexKey decodes a prune-index key back into its components.
//
// Key layout: 0x02 | pruneAfterBE(8B) | addrLen(1B) | addr | nonce(32B)
func parsePruneIndexKey(key []byte) (addr sdk.AccAddress, nonce types.Nonce, pruneAfterUnix int64, err error) {
	// Strip the 0x02 prefix byte.
	prefixLen := len(types.KeyPrefixNonceByPruneAfter)
	if len(key) < prefixLen+8+1+types.NonceSize {
		err = fmt.Errorf("prune index key too short: %d bytes", len(key))
		return
	}
	key = key[prefixLen:]

	// Next 8 bytes: big-endian pruneAfter unix timestamp.
	pruneAfterUnix = int64(key[0])<<56 | int64(key[1])<<48 |
		int64(key[2])<<40 | int64(key[3])<<32 |
		int64(key[4])<<24 | int64(key[5])<<16 |
		int64(key[6])<<8 | int64(key[7])
	key = key[8:]

	// Next byte: address length prefix.
	addrLen := int(key[0])
	key = key[1:]
	if len(key) < addrLen+types.NonceSize {
		err = fmt.Errorf("prune index key truncated after addr length")
		return
	}

	addr = make(sdk.AccAddress, addrLen)
	copy(addr, key[:addrLen])
	key = key[addrLen:]

	nonce, err = types.NonceFromBytes(key[:types.NonceSize])
	return
}

// ── Nonce record construction helper ─────────────────────────────────────────

// NewNonceRecord constructs a NonceRecord stamped with the current block time
// and a prune_after derived from the authorization's valid_before + grace period.
func (k Keeper) NewNonceRecord(
	ctx context.Context,
	auth types.Authorization,
) types.NonceRecord {
	sdkCtx := sdk.UnwrapSDKContext(ctx)
	params := k.GetParams(ctx)

	pruneAfter := auth.ValidBefore.Add(
		time.Duration(params.NoncePruneGracePeriodSeconds) * time.Second,
	)

	fromAddr, _ := sdk.AccAddressFromBech32(auth.From)

	return types.NonceRecord{
		From:       fromAddr.String(),
		Nonce:      auth.Nonce,
		ConsumedAt: sdkCtx.BlockTime(),
		PruneAfter: pruneAfter,
	}
}
