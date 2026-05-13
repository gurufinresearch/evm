package keeper

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/cosmos/cosmos-sdk/crypto/keys/secp256k1"
	sdk "github.com/cosmos/cosmos-sdk/types"
	authtypes "github.com/cosmos/cosmos-sdk/x/auth/types"
	govtypes "github.com/cosmos/cosmos-sdk/x/gov/types"

	"github.com/cosmos/evm/crypto/ethsecp256k1"
	"github.com/cosmos/evm/x/wauth/types"
)

func TestMsgTransferWithAuthorization(t *testing.T) {
	env := newTestEnv(t)
	ctx := env.CtxGo()
	srv := NewMsgServer(env.K)
	coins := sdk.NewCoins(sdk.NewInt64Coin("stake", 100))

	t.Run("nil request", func(t *testing.T) {
		_, err := srv.TransferWithAuthorization(ctx, nil)
		require.Error(t, err)
	})

	t.Run("expired", func(t *testing.T) {
		nonce := env.randomNonce(t)
		bt := env.Ctx.BlockTime()
		auth := types.NewAuthorization(env.Sender, env.Receiver, coins, nonce,
			bt.Add(-2*time.Hour), bt.Add(-time.Hour), testChainID, "")
		sig := signAuthorization(t, env.SenderPriv, auth)
		msg := types.NewMsgTransferWithAuthorization(env.Facilit, auth, sig)
		_, err := srv.TransferWithAuthorization(ctx, msg)
		require.Error(t, err)
	})

	t.Run("not yet valid", func(t *testing.T) {
		nonce := env.randomNonce(t)
		bt := env.Ctx.BlockTime()
		auth := types.NewAuthorization(env.Sender, env.Receiver, coins, nonce,
			bt.Add(time.Hour), bt.Add(2*time.Hour), testChainID, "")
		sig := signAuthorization(t, env.SenderPriv, auth)
		msg := types.NewMsgTransferWithAuthorization(env.Facilit, auth, sig)
		_, err := srv.TransferWithAuthorization(ctx, msg)
		require.Error(t, err)
	})

	t.Run("nonce replay", func(t *testing.T) {
		nonce := env.randomNonce(t)
		auth := env.newAuthorization(coins, nonce)
		sig := signAuthorization(t, env.SenderPriv, auth)
		msg := types.NewMsgTransferWithAuthorization(env.Facilit, auth, sig)
		_, err := srv.TransferWithAuthorization(ctx, msg)
		require.NoError(t, err)
		_, err = srv.TransferWithAuthorization(ctx, msg)
		require.ErrorIs(t, err, types.ErrNonceAlreadyUsed)
	})

	t.Run("chain id mismatch", func(t *testing.T) {
		nonce := env.randomNonce(t)
		va, vb := env.validAuthWindow()
		auth := types.NewAuthorization(env.Sender, env.Receiver, coins, nonce, va, vb, "wrong-chain", "")
		sig := signAuthorization(t, env.SenderPriv, auth)
		msg := types.NewMsgTransferWithAuthorization(env.Facilit, auth, sig)
		_, err := srv.TransferWithAuthorization(ctx, msg)
		require.Error(t, err)
	})

	t.Run("denom not allowed", func(t *testing.T) {
		require.NoError(t, env.K.SetParams(ctx, types.NewParams(3600, 600, []string{"uatom"})))
		t.Cleanup(func() { require.NoError(t, env.K.SetParams(ctx, types.DefaultParams())) })
		nonce := env.randomNonce(t)
		auth := env.newAuthorization(sdk.NewCoins(sdk.NewInt64Coin("stake", 1)), nonce)
		sig := signAuthorization(t, env.SenderPriv, auth)
		msg := types.NewMsgTransferWithAuthorization(env.Facilit, auth, sig)
		_, err := srv.TransferWithAuthorization(ctx, msg)
		require.ErrorIs(t, err, types.ErrDenomNotAllowed)
	})

	t.Run("unknown sender account", func(t *testing.T) {
		otherPriv, err := ethsecp256k1.GenerateKey()
		require.NoError(t, err)
		otherPub := otherPriv.PubKey().(*ethsecp256k1.PubKey)
		otherAddr := sdk.AccAddress(otherPub.Address())
		nonce := env.randomNonce(t)
		va, vb := env.validAuthWindow()
		auth := types.NewAuthorization(otherAddr, env.Receiver, coins, nonce, va, vb, testChainID, "")
		sig := signAuthorization(t, otherPriv, auth)
		msg := types.NewMsgTransferWithAuthorization(env.Facilit, auth, sig)
		_, err = srv.TransferWithAuthorization(ctx, msg)
		require.Error(t, err)
	})

	t.Run("sender without pubkey", func(t *testing.T) {
		otherPriv, err := ethsecp256k1.GenerateKey()
		require.NoError(t, err)
		otherPub := otherPriv.PubKey().(*ethsecp256k1.PubKey)
		otherAddr := sdk.AccAddress(otherPub.Address())
		env.Acc.SetAccount(otherAddr, authtypes.NewBaseAccountWithAddress(otherAddr))
		t.Cleanup(func() { env.Acc.SetAccount(otherAddr, nil) })
		nonce := env.randomNonce(t)
		va, vb := env.validAuthWindow()
		auth := types.NewAuthorization(otherAddr, env.Receiver, coins, nonce, va, vb, testChainID, "")
		sig := signAuthorization(t, otherPriv, auth)
		msg := types.NewMsgTransferWithAuthorization(env.Facilit, auth, sig)
		_, err = srv.TransferWithAuthorization(ctx, msg)
		require.ErrorIs(t, err, types.ErrInvalidSignature)
	})

	t.Run("blocked recipient", func(t *testing.T) {
		env.Bank.SetBlocked(env.Receiver, true)
		t.Cleanup(func() { env.Bank.SetBlocked(env.Receiver, false) })
		nonce := env.randomNonce(t)
		auth := env.newAuthorization(coins, nonce)
		sig := signAuthorization(t, env.SenderPriv, auth)
		msg := types.NewMsgTransferWithAuthorization(env.Facilit, auth, sig)
		_, err := srv.TransferWithAuthorization(ctx, msg)
		require.Error(t, err)
	})

	t.Run("bank send error", func(t *testing.T) {
		env.Bank.sendErr = errors.New("insufficient funds")
		t.Cleanup(func() { env.Bank.sendErr = nil })
		nonce := env.randomNonce(t)
		auth := env.newAuthorization(coins, nonce)
		sig := signAuthorization(t, env.SenderPriv, auth)
		msg := types.NewMsgTransferWithAuthorization(env.Facilit, auth, sig)
		_, err := srv.TransferWithAuthorization(ctx, msg)
		require.Error(t, err)
	})

	t.Run("success", func(t *testing.T) {
		env.Bank.ResetSendCalls()
		nonce := env.randomNonce(t)
		auth := env.newAuthorization(coins, nonce)
		sig := signAuthorization(t, env.SenderPriv, auth)
		msg := types.NewMsgTransferWithAuthorization(env.Facilit, auth, sig)
		res, err := srv.TransferWithAuthorization(ctx, msg)
		require.NoError(t, err)
		require.Equal(t, auth.From, res.From)
		require.Equal(t, nonce.String(), res.NonceHex)
		require.True(t, env.K.HasNonce(ctx, env.Sender, nonce))
		require.Equal(t, 1, env.Bank.SendCalls())
	})
}

func TestMsgReceiveWithAuthorization(t *testing.T) {
	env := newTestEnv(t)
	ctx := env.CtxGo()
	srv := NewMsgServer(env.K)
	coins := sdk.NewCoins(sdk.NewInt64Coin("stake", 50))

	t.Run("nil request", func(t *testing.T) {
		_, err := srv.ReceiveWithAuthorization(ctx, nil)
		require.Error(t, err)
	})

	t.Run("success receiver submits", func(t *testing.T) {
		nonce := env.randomNonce(t)
		auth := env.newAuthorization(coins, nonce)
		sig := signAuthorization(t, env.SenderPriv, auth)
		msg := types.NewMsgReceiveWithAuthorization(env.Receiver, auth, sig)
		_, err := srv.ReceiveWithAuthorization(ctx, msg)
		require.NoError(t, err)
		require.True(t, env.K.HasNonce(ctx, env.Sender, nonce))
	})
}

func TestMsgMultiTransferWithAuthorization(t *testing.T) {
	env := newTestEnv(t)
	ctx := env.CtxGo()
	srv := NewMsgServer(env.K)
	coins := sdk.NewCoins(sdk.NewInt64Coin("stake", 10))

	t.Run("nil request", func(t *testing.T) {
		_, err := srv.MultiTransferWithAuthorization(ctx, nil)
		require.Error(t, err)
	})

	t.Run("empty items", func(t *testing.T) {
		msg := types.NewMsgMultiTransferWithAuthorization(env.Facilit, nil)
		_, err := srv.MultiTransferWithAuthorization(ctx, msg)
		require.Error(t, err)
	})

	t.Run("duplicate from_nonce in batch", func(t *testing.T) {
		nonce := env.randomNonce(t)
		auth := env.newAuthorization(coins, nonce)
		sig := signAuthorization(t, env.SenderPriv, auth)
		item := types.SignedAuthorization{Authorization: auth, Signature: sig}
		msg := types.NewMsgMultiTransferWithAuthorization(env.Facilit, []types.SignedAuthorization{item, item})
		res, err := srv.MultiTransferWithAuthorization(ctx, msg)
		require.NoError(t, err)
		require.Equal(t, uint32(1), res.SuccessCount)
		require.Len(t, res.Results, 2)
		require.True(t, res.Results[0].Success)
		require.Empty(t, res.Results[0].Error)
		require.False(t, res.Results[1].Success)
		require.Contains(t, res.Results[1].Error, "nonce")
		require.True(t, env.K.HasNonce(ctx, env.Sender, nonce))
	})

	t.Run("mixed blocked then ok", func(t *testing.T) {
		r2 := sdk.AccAddress(secp256k1.GenPrivKey().PubKey().Address())
		env.Bank.SetBlocked(r2, true)
		t.Cleanup(func() { env.Bank.SetBlocked(r2, false) })
		n1 := env.randomNonce(t)
		n2 := env.randomNonce(t)
		va, vb := env.validAuthWindow()
		a1 := types.NewAuthorization(env.Sender, env.Receiver, coins, n1, va, vb, testChainID, "")
		a2 := types.NewAuthorization(env.Sender, r2, coins, n2, va, vb, testChainID, "")
		items := []types.SignedAuthorization{
			{Authorization: a1, Signature: signAuthorization(t, env.SenderPriv, a1)},
			{Authorization: a2, Signature: signAuthorization(t, env.SenderPriv, a2)},
		}
		res, err := srv.MultiTransferWithAuthorization(ctx, types.NewMsgMultiTransferWithAuthorization(env.Facilit, items))
		require.NoError(t, err)
		require.Equal(t, uint32(1), res.SuccessCount)
		require.Len(t, res.Results, 2)
		require.True(t, res.Results[0].Success)
		require.False(t, res.Results[1].Success)
		require.Contains(t, res.Results[1].Error, "blocked")
		require.True(t, env.K.HasNonce(ctx, env.Sender, n1))
		require.False(t, env.K.HasNonce(ctx, env.Sender, n2))
	})

	t.Run("mixed send fails on second first still succeeds", func(t *testing.T) {
		n1 := env.randomNonce(t)
		n2 := env.randomNonce(t)
		a1 := env.newAuthorization(coins, n1)
		a2 := env.newAuthorization(coins, n2)
		items := []types.SignedAuthorization{
			{Authorization: a1, Signature: signAuthorization(t, env.SenderPriv, a1)},
			{Authorization: a2, Signature: signAuthorization(t, env.SenderPriv, a2)},
		}
		calls := 0
		env.Bank.SendCoinsFn = func(c context.Context, from, to sdk.AccAddress, amt sdk.Coins) error {
			calls++
			if calls >= 2 {
				return fmt.Errorf("stop on second send")
			}
			return nil
		}
		t.Cleanup(func() { env.Bank.SendCoinsFn = nil })
		res, err := srv.MultiTransferWithAuthorization(ctx, types.NewMsgMultiTransferWithAuthorization(env.Facilit, items))
		require.NoError(t, err)
		require.Equal(t, uint32(1), res.SuccessCount)
		require.True(t, res.Results[0].Success)
		require.False(t, res.Results[1].Success)
		require.Contains(t, res.Results[1].Error, "bank.SendCoins")
		require.True(t, env.K.HasNonce(ctx, env.Sender, n1))
		require.False(t, env.K.HasNonce(ctx, env.Sender, n2))
	})

	t.Run("success two items", func(t *testing.T) {
		n1 := env.randomNonce(t)
		n2 := env.randomNonce(t)
		a1 := env.newAuthorization(coins, n1)
		a2 := env.newAuthorization(coins, n2)
		items := []types.SignedAuthorization{
			{Authorization: a1, Signature: signAuthorization(t, env.SenderPriv, a1)},
			{Authorization: a2, Signature: signAuthorization(t, env.SenderPriv, a2)},
		}
		res, err := srv.MultiTransferWithAuthorization(ctx, types.NewMsgMultiTransferWithAuthorization(env.Facilit, items))
		require.NoError(t, err)
		require.Equal(t, uint32(2), res.SuccessCount)
		require.Len(t, res.Results, 2)
		require.True(t, res.Results[0].Success && res.Results[1].Success)
		require.True(t, env.K.HasNonce(ctx, env.Sender, n1))
		require.True(t, env.K.HasNonce(ctx, env.Sender, n2))
	})
}

func TestMsgCancelAuthorization(t *testing.T) {
	env := newTestEnv(t)
	ctx := env.CtxGo()
	srv := NewMsgServer(env.K)

	t.Run("nil request", func(t *testing.T) {
		_, err := srv.CancelAuthorization(ctx, nil)
		require.Error(t, err)
	})

	t.Run("success", func(t *testing.T) {
		nonce := env.randomNonce(t)
		msg := types.NewMsgCancelAuthorization(env.Sender, nonce)
		_, err := srv.CancelAuthorization(ctx, msg)
		require.NoError(t, err)
		require.True(t, env.K.HasNonce(ctx, env.Sender, nonce))
	})

	t.Run("nonce already used", func(t *testing.T) {
		nonce := env.randomNonce(t)
		msg := types.NewMsgCancelAuthorization(env.Sender, nonce)
		_, err := srv.CancelAuthorization(ctx, msg)
		require.NoError(t, err)
		_, err = srv.CancelAuthorization(ctx, msg)
		require.ErrorIs(t, err, types.ErrNonceAlreadyUsed)
	})
}

func TestMsgUpdateParams(t *testing.T) {
	env := newTestEnv(t)
	ctx := env.CtxGo()
	srv := NewMsgServer(env.K)
	authAddr := authtypes.NewModuleAddress(govtypes.ModuleName)

	t.Run("nil request", func(t *testing.T) {
		_, err := srv.UpdateParams(ctx, nil)
		require.Error(t, err)
	})

	t.Run("wrong authority", func(t *testing.T) {
		msg := types.NewMsgUpdateParams(sdk.AccAddress(secp256k1.GenPrivKey().PubKey().Address()), types.DefaultParams())
		_, err := srv.UpdateParams(ctx, msg)
		require.Error(t, err)
	})

	t.Run("invalid params", func(t *testing.T) {
		msg := types.NewMsgUpdateParams(authAddr, types.NewParams(0, 600, nil))
		_, err := srv.UpdateParams(ctx, msg)
		require.Error(t, err)
	})

	t.Run("success", func(t *testing.T) {
		p := types.NewParams(5400, 400, []string{"stake"})
		msg := types.NewMsgUpdateParams(authAddr, p)
		_, err := srv.UpdateParams(ctx, msg)
		require.NoError(t, err)
		got := env.K.GetParams(ctx)
		require.True(t, got.Equal(p))
	})
}
