package wauth

import (
	"strings"
	"testing"
	"time"

	storetypes "cosmossdk.io/store/types"
	"github.com/stretchr/testify/require"

	"github.com/cosmos/cosmos-sdk/crypto/keys/secp256k1"
	"github.com/cosmos/cosmos-sdk/runtime"
	"github.com/cosmos/cosmos-sdk/testutil"
	sdk "github.com/cosmos/cosmos-sdk/types"
	moduletestutil "github.com/cosmos/cosmos-sdk/types/module/testutil"
	authtypes "github.com/cosmos/cosmos-sdk/x/auth/types"
	govtypes "github.com/cosmos/cosmos-sdk/x/gov/types"

	"github.com/cosmos/evm/x/wauth/keeper"
	"github.com/cosmos/evm/x/wauth/types"
)

func newTestKeeper(t *testing.T) (sdk.Context, keeper.Keeper) {
	t.Helper()
	key := storetypes.NewKVStoreKey(types.StoreKey)
	tKey := storetypes.NewTransientStoreKey("wauth_test_transient")
	ctx := testutil.DefaultContext(key, tKey)
	encCfg := moduletestutil.MakeTestEncodingConfig()
	authority := authtypes.NewModuleAddress(govtypes.ModuleName).String()
	k := keeper.NewKeeper(encCfg.Codec, runtime.NewKVStoreService(key), nil, nil, authority)
	return ctx, k
}

func TestInitGenesisDefault(t *testing.T) {
	ctx, k := newTestKeeper(t)
	gs := types.DefaultGenesisState()

	require.NotPanics(t, func() {
		InitGenesis(ctx, k, gs)
	})

	p := k.GetParams(ctx)
	require.Equal(t, types.DefaultMaxValidWindowSeconds, p.MaxValidWindowSeconds)
	require.Equal(t, types.DefaultNoncePruneGracePeriodSeconds, p.NoncePruneGracePeriodSeconds)
}

func TestInitGenesisWithNonceRecord(t *testing.T) {
	ctx, k := newTestKeeper(t)
	from := sdk.AccAddress(secp256k1.GenPrivKey().PubKey().Address())
	nonce := make([]byte, types.NonceSize)
	for i := range nonce {
		nonce[i] = 0xab
	}
	now := time.Date(2025, 3, 1, 12, 0, 0, 0, time.UTC)
	rec := types.NonceRecord{
		From:       from.String(),
		Nonce:      nonce,
		ConsumedAt: now,
		PruneAfter: now.Add(time.Hour),
	}
	gs := types.NewGenesisState(types.DefaultParams(), []types.NonceRecord{rec})

	require.NotPanics(t, func() {
		InitGenesis(ctx, k, gs)
	})

	n, err := types.NonceFromBytes(nonce)
	require.NoError(t, err)
	require.True(t, k.HasNonce(ctx, from, n))
}

func TestInitGenesisPanicsInvalidState(t *testing.T) {
	ctx, k := newTestKeeper(t)
	bad := types.NewGenesisState(types.NewParams(0, 600, nil), nil)

	require.Panics(t, func() {
		InitGenesis(ctx, k, bad)
	})
}

func TestInitGenesisPanicsInvalidFromBech32(t *testing.T) {
	ctx, k := newTestKeeper(t)
	nonce := make([]byte, types.NonceSize)
	nonce[0] = 1
	now := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	gs := types.NewGenesisState(types.DefaultParams(), []types.NonceRecord{{
		From:       "not-a-valid-bech32-address",
		Nonce:      nonce,
		ConsumedAt: now,
		PruneAfter: now.Add(time.Hour),
	}})
	require.NoError(t, gs.Validate())

	require.Panics(t, func() {
		InitGenesis(ctx, k, gs)
	})
}

func TestExportGenesisOmitsPrunableRecords(t *testing.T) {
	ctx, k := newTestKeeper(t)
	block := time.Date(2026, 1, 10, 0, 0, 0, 0, time.UTC)
	ctx = ctx.WithBlockTime(block)

	from := sdk.AccAddress(secp256k1.GenPrivKey().PubKey().Address())
	nonce := make([]byte, types.NonceSize)
	nonce[0] = 0x11
	kept := types.NonceRecord{
		From:       from.String(),
		Nonce:      nonce,
		ConsumedAt: block.Add(-2 * time.Hour),
		PruneAfter: block.Add(time.Hour),
	}
	dropped := types.NonceRecord{
		From:       from.String(),
		Nonce:      append([]byte{0x22}, nonce[1:]...),
		ConsumedAt: block.Add(-4 * time.Hour),
		PruneAfter: block.Add(-time.Hour),
	}
	gs := types.NewGenesisState(types.DefaultParams(), []types.NonceRecord{kept, dropped})
	InitGenesis(ctx, k, gs)

	out := ExportGenesis(ctx, k)
	require.NoError(t, out.Params.Validate())
	require.Len(t, out.NonceRecords, 1)
	require.Equal(t, kept.Nonce, out.NonceRecords[0].Nonce)
}

func TestExportGenesisRoundTripParams(t *testing.T) {
	ctx, k := newTestKeeper(t)
	params := types.NewParams(7200, 300, []string{"stake"})
	gs := types.NewGenesisState(params, nil)
	InitGenesis(ctx, k, gs)

	out := ExportGenesis(ctx, k)
	require.True(t, out.Params.Equal(params))
	require.Empty(t, out.NonceRecords)
}

func TestGenesisValidateRejectsShortNonce(t *testing.T) {
	from := sdk.AccAddress(secp256k1.GenPrivKey().PubKey().Address())
	now := time.Date(2025, 6, 1, 0, 0, 0, 0, time.UTC)
	gs := types.NewGenesisState(types.DefaultParams(), []types.NonceRecord{{
		From:       from.String(),
		Nonce:      []byte{1, 2, 3},
		ConsumedAt: now,
		PruneAfter: now.Add(time.Hour),
	}})
	require.Error(t, gs.Validate())
}

func TestExportGenesisEmptyStore(t *testing.T) {
	ctx, k := newTestKeeper(t)
	ctx = ctx.WithBlockTime(time.Now().UTC())
	out := ExportGenesis(ctx, k)
	require.NoError(t, out.Validate())
	require.True(t, strings.Contains(out.Params.String(), "MaxValidWindowSeconds"))
}
