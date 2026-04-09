package wauth

import (
	"fmt"

	sdk "github.com/cosmos/cosmos-sdk/types"

	"github.com/cosmos/evm/x/wauth/keeper"
	"github.com/cosmos/evm/x/wauth/types"
)

// InitGenesis initialises the module's KVStore from a GenesisState.
//
// Validation order:
//  1. Validate the full GenesisState (params + records).
//  2. Persist params.
//  3. Persist each NonceRecord under its primary key and prune-index key.
//
// Panics on any error — genesis failures are unrecoverable.
func InitGenesis(ctx sdk.Context, k keeper.Keeper, gs *types.GenesisState) {
	if err := gs.Validate(); err != nil {
		panic(fmt.Sprintf("wauth: invalid genesis state: %v", err))
	}

	if err := k.SetParams(ctx, gs.Params); err != nil {
		panic(fmt.Sprintf("wauth: failed to set params at genesis: %v", err))
	}

	for _, record := range gs.NonceRecords {
		addr, err := sdk.AccAddressFromBech32(record.From)
		if err != nil {
			panic(fmt.Sprintf(
				"wauth: invalid from address %q in genesis nonce_records: %v",
				record.From, err,
			))
		}

		nonce, err := types.NonceFromBytes(record.Nonce)
		if err != nil {
			panic(fmt.Sprintf(
				"wauth: invalid nonce in genesis nonce_records for %s: %v",
				record.From, err,
			))
		}

		k.SetNonceRecord(ctx, addr, nonce, record)
	}
}

// ExportGenesis snapshots the current module state into a GenesisState.
//
// Only NonceRecords that have not yet reached their prune_after time are
// exported — expired records are omitted to keep genesis file size bounded.
// The EndBlocker on the restored chain will handle any stragglers.
func ExportGenesis(ctx sdk.Context, k keeper.Keeper) *types.GenesisState {
	sdkCtx := sdk.UnwrapSDKContext(ctx)
	blockTime := sdkCtx.BlockTime()

	params := k.GetParams(ctx)

	var records []types.NonceRecord
	k.IterateAllNonceRecords(ctx, func(r types.NonceRecord) bool {
		// Omit records that are already past their prune window.
		// They would be pruned on the first EndBlocker of the restored chain anyway.
		if !r.PruneAfter.After(blockTime) {
			return false // skip, continue iteration
		}
		records = append(records, r)
		return false
	})

	return types.NewGenesisState(params, records)
}
