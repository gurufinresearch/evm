package keeper

import (
	"context"

	"github.com/cosmos/evm/x/wauth/types"
)

// GetParams retrieves the current module parameters from the KVStore.
// Panics if the stored bytes cannot be unmarshalled — this indicates state
// corruption and the node should halt rather than proceed with zero-value params.
func (k Keeper) GetParams(ctx context.Context) types.Params {
	store := k.store(ctx)
	bz := store.Get(types.KeyPrefixParams)
	if bz == nil {
		return types.DefaultParams()
	}
	var params types.Params
	k.cdc.MustUnmarshal(bz, &params)
	return params
}

// SetParams persists params to the KVStore.
// Callers must call params.Validate() before SetParams — this function does
// not re-validate.
func (k Keeper) SetParams(ctx context.Context, params types.Params) error {
	bz, err := k.cdc.Marshal(&params)
	if err != nil {
		return err
	}
	k.store(ctx).Set(types.KeyPrefixParams, bz)
	return nil
}
