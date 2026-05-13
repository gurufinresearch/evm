package wauth

import (
	"fmt"

	sdk "github.com/cosmos/cosmos-sdk/types"

	"github.com/cosmos/evm/x/wauth/keeper"
	"github.com/cosmos/evm/x/wauth/types"
)

// InitGenesis loads params and nonce records from genesis into state.
// Panics on error (genesis must be valid).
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

// ExportGenesis builds genesis state from the keeper.
// Nonce records with prune_after at or before block time are skipped.
func ExportGenesis(ctx sdk.Context, k keeper.Keeper) *types.GenesisState {
	sdkCtx := sdk.UnwrapSDKContext(ctx)
	blockTime := sdkCtx.BlockTime()

	params := k.GetParams(ctx)

	var records []types.NonceRecord
	k.IterateAllNonceRecords(ctx, func(r types.NonceRecord) bool {
		// Skip rows the pruner would drop on the next EndBlock anyway.
		if !r.PruneAfter.After(blockTime) {
			return false
		}
		records = append(records, r)
		return false
	})

	return types.NewGenesisState(params, records)
}
