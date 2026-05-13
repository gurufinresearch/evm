package keeper

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	sdk "github.com/cosmos/cosmos-sdk/types"

	"github.com/cosmos/evm/x/wauth/types"
)

func TestNonceRecordRoundTrip(t *testing.T) {
	env := newTestEnv(t)
	ctx := env.CtxGo()
	nonce := env.randomNonce(t)
	auth := env.newAuthorization(sdk.NewCoins(sdk.NewInt64Coin("stake", 1)), nonce)
	sig := signAuthorization(t, env.SenderPriv, auth)

	msg := types.NewMsgTransferWithAuthorization(env.Facilit, auth, sig)
	_, err := NewMsgServer(env.K).TransferWithAuthorization(ctx, msg)
	require.NoError(t, err)

	require.True(t, env.K.HasNonce(ctx, env.Sender, nonce))
	rec, ok := env.K.GetNonceRecord(ctx, env.Sender, nonce)
	require.True(t, ok)
	require.Equal(t, env.Sender.String(), rec.From)
}

func TestIterateNonceRecordsByAddress(t *testing.T) {
	env := newTestEnv(t)
	ctx := env.CtxGo()
	srv := NewMsgServer(env.K)

	n1 := env.randomNonce(t)
	n2 := env.randomNonce(t)
	coins := sdk.NewCoins(sdk.NewInt64Coin("stake", 1))

	for _, n := range []types.Nonce{n1, n2} {
		auth := env.newAuthorization(coins, n)
		sig := signAuthorization(t, env.SenderPriv, auth)
		msg := types.NewMsgTransferWithAuthorization(env.Facilit, auth, sig)
		_, err := srv.TransferWithAuthorization(ctx, msg)
		require.NoError(t, err)
	}

	var seen int
	env.K.IterateNonceRecordsByAddress(ctx, env.Sender, func(r types.NonceRecord) bool {
		seen++
		return false
	})
	require.Equal(t, 2, seen)
}

func TestIterateAllNonceRecordsStops(t *testing.T) {
	env := newTestEnv(t)
	ctx := env.CtxGo()
	nonce := env.randomNonce(t)
	auth := env.newAuthorization(sdk.NewCoins(sdk.NewInt64Coin("stake", 1)), nonce)
	sig := signAuthorization(t, env.SenderPriv, auth)
	_, err := NewMsgServer(env.K).TransferWithAuthorization(ctx,
		types.NewMsgTransferWithAuthorization(env.Facilit, auth, sig))
	require.NoError(t, err)

	calls := 0
	env.K.IterateAllNonceRecords(ctx, func(r types.NonceRecord) bool {
		calls++
		return true
	})
	require.Equal(t, 1, calls)
}

func TestPruneExpiredNonces(t *testing.T) {
	env := newTestEnv(t)
	ctx := env.CtxGo()
	nonce := env.randomNonce(t)
	record := types.NonceRecord{
		From:       env.Sender.String(),
		Nonce:      nonce.Bytes(),
		ConsumedAt: env.Ctx.BlockTime().Add(-2 * time.Hour),
		PruneAfter: env.Ctx.BlockTime().Add(-time.Minute),
	}
	env.K.SetNonceRecord(ctx, env.Sender, nonce, record)

	n := env.K.PruneExpiredNonces(ctx)
	require.Equal(t, 1, n)
	require.False(t, env.K.HasNonce(ctx, env.Sender, nonce))
}

func TestPruneExpiredNoncesKeepsFuture(t *testing.T) {
	env := newTestEnv(t)
	ctx := env.CtxGo()
	nonce := env.randomNonce(t)
	record := types.NonceRecord{
		From:       env.Sender.String(),
		Nonce:      nonce.Bytes(),
		ConsumedAt: env.Ctx.BlockTime(),
		PruneAfter: env.Ctx.BlockTime().Add(time.Hour),
	}
	env.K.SetNonceRecord(ctx, env.Sender, nonce, record)
	require.Zero(t, env.K.PruneExpiredNonces(ctx))
	require.True(t, env.K.HasNonce(ctx, env.Sender, nonce))
}

func TestParsePruneIndexKeyRoundTrip(t *testing.T) {
	addr := sdk.AccAddress(bytesRepeat(0xab, 20))
	var nonce types.Nonce
	copy(nonce[:], bytesRepeat(0xcd, 32))
	pruneAfter := int64(1700000000)

	key := types.NoncePruneKey(pruneAfter, addr, nonce)
	gotAddr, gotNonce, gotUnix, err := parsePruneIndexKey(key)
	require.NoError(t, err)
	require.Equal(t, addr.String(), gotAddr.String())
	require.Equal(t, nonce, gotNonce)
	require.Equal(t, pruneAfter, gotUnix)
}

func TestParsePruneIndexKeyTooShort(t *testing.T) {
	_, _, _, err := parsePruneIndexKey([]byte{0x02, 0x01})
	require.Error(t, err)
}

func bytesRepeat(b byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = b
	}
	return out
}

func TestNewNonceRecordPruneAfter(t *testing.T) {
	env := newTestEnv(t)
	ctx := env.CtxGo()
	nonce := env.randomNonce(t)
	auth := env.newAuthorization(sdk.NewCoins(sdk.NewInt64Coin("stake", 1)), nonce)
	rec := env.K.NewNonceRecord(ctx, auth)
	params := env.K.GetParams(ctx)
	want := auth.ValidBefore.Add(time.Duration(params.NoncePruneGracePeriodSeconds) * time.Second)
	require.Equal(t, want.UTC(), rec.PruneAfter.UTC())
}
