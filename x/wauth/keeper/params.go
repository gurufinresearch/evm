package keeper

import (
	"context"

	"github.com/cosmos/evm/x/wauth/types"
)

// GetParams loads params from KV or defaults if unset (MustUnmarshal on corrupt data).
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

// SetParams writes params (caller must validate).
func (k Keeper) SetParams(ctx context.Context, params types.Params) error {
	bz, err := k.cdc.Marshal(&params)
	if err != nil {
		return err
	}
	k.store(ctx).Set(types.KeyPrefixParams, bz)
	return nil
}
