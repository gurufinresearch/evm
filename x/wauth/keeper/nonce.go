package keeper

import (
	"context"
	"fmt"
	"time"

	storetypes "cosmossdk.io/store/types"
	sdk "github.com/cosmos/cosmos-sdk/types"

	"github.com/cosmos/evm/x/wauth/types"
)

// HasNonce reports whether (addr, nonce) is already in the primary index.
func (k Keeper) HasNonce(ctx context.Context, addr sdk.AccAddress, nonce types.Nonce) bool {
	return k.store(ctx).Has(types.NonceKey(addr, nonce))
}

// GetNonceRecord returns the stored NonceRecord, if any.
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

// SetNonceRecord writes the primary key and prune index (call after SendCoins or cancel).
func (k Keeper) SetNonceRecord(
	ctx context.Context,
	addr sdk.AccAddress,
	nonce types.Nonce,
	record types.NonceRecord,
) {
	store := k.store(ctx)

	bz := k.cdc.MustMarshal(&record)
	store.Set(types.NonceKey(addr, nonce), bz)

	pruneKey := types.NoncePruneKey(record.PruneAfter.Unix(), addr, nonce)
	store.Set(pruneKey, []byte{})
}

// DeleteNonceRecord removes primary and prune keys (used by PruneExpiredNonces).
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

// IterateNonceRecordsByAddress walks primary keys for addr; cb return true stops.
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

// IterateAllNonceRecords walks all primary nonce records (e.g. export).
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

// PruneExpiredNonces deletes nonce rows with prune_after <= block time via the prune index.
func (k Keeper) PruneExpiredNonces(ctx context.Context) int {
	sdkCtx := sdk.UnwrapSDKContext(ctx)
	blockTime := sdkCtx.BlockTime()
	store := k.store(ctx)

	start := types.KeyPrefixNonceByPruneAfter
	end := types.NoncePruneUpperBound(blockTime.Unix())

	iter := store.Iterator(start, end)
	defer iter.Close()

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

func parsePruneIndexKey(key []byte) (addr sdk.AccAddress, nonce types.Nonce, pruneAfterUnix int64, err error) {
	prefixLen := len(types.KeyPrefixNonceByPruneAfter)
	if len(key) < prefixLen+8+1+types.NonceSize {
		err = fmt.Errorf("prune index key too short: %d bytes", len(key))
		return
	}
	key = key[prefixLen:]

	pruneAfterUnix = int64(key[0])<<56 | int64(key[1])<<48 |
		int64(key[2])<<40 | int64(key[3])<<32 |
		int64(key[4])<<24 | int64(key[5])<<16 |
		int64(key[6])<<8 | int64(key[7])
	key = key[8:]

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

// NewNonceRecord builds a NonceRecord for a consumed authorization.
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
