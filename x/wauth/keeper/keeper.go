package keeper

import (
	"context"
	"fmt"

	"cosmossdk.io/core/store"
	"cosmossdk.io/log"
	storetypes "cosmossdk.io/store/types"
	"github.com/cosmos/cosmos-sdk/codec"
	"github.com/cosmos/cosmos-sdk/runtime"
	sdk "github.com/cosmos/cosmos-sdk/types"

	"github.com/cosmos/evm/x/wauth/types"
)

// Keeper holds all state for the wauth module.
//
// The keeper owns two KVStore sub-spaces:
//
//	Primary   0x01 | lenPrefix(addr) | nonce(32B)  → NonceRecord (protobuf)
//	PruneIdx  0x02 | pruneAfterBE(8B) | lenPrefix(addr) | nonce(32B) → []byte{}
//	Params    0x03 → Params (protobuf)
//
// The prune index exists purely so EndBlocker can do an O(prunable) range scan
// instead of a full store scan. Both indexes are written atomically on every
// nonce consumption and deleted atomically on prune.
type Keeper struct {
	cdc           codec.BinaryCodec
	storeService  store.KVStoreService
	accountKeeper types.AccountKeeper
	bankKeeper    types.BankKeeper

	// authority is the bech32 address allowed to submit MsgUpdateParams.
	// Set to the governance module account address at construction.
	authority string
}

// NewKeeper constructs a Keeper. Panics if any required dependency is nil.
func NewKeeper(
	cdc codec.BinaryCodec,
	storeService store.KVStoreService,
	accountKeeper types.AccountKeeper,
	bankKeeper types.BankKeeper,
	authority string,
) Keeper {
	if _, err := sdk.AccAddressFromBech32(authority); err != nil {
		panic(fmt.Sprintf("wauth: invalid authority address %q: %v", authority, err))
	}
	return Keeper{
		cdc:           cdc,
		storeService:  storeService,
		accountKeeper: accountKeeper,
		bankKeeper:    bankKeeper,
		authority:     authority,
	}
}

// Authority returns the bech32 address of the governance authority.
func (k Keeper) Authority() string { return k.authority }

// Logger returns a module-scoped logger.
func (k Keeper) Logger(ctx context.Context) log.Logger {
	sdkCtx := sdk.UnwrapSDKContext(ctx)
	return sdkCtx.Logger().With("module", "x/"+types.ModuleName)
}

// store returns the module's KVStore from the context.
func (k Keeper) store(ctx context.Context) storetypes.KVStore {
	return runtime.KVStoreAdapter(k.storeService.OpenKVStore(ctx))
}
