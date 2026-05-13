package keeper

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/cosmos/cosmos-sdk/crypto/keys/secp256k1"
	sdk "github.com/cosmos/cosmos-sdk/types"
	"github.com/cosmos/cosmos-sdk/types/query"
	authtypes "github.com/cosmos/cosmos-sdk/x/auth/types"
	"github.com/ethereum/go-ethereum/accounts"

	"github.com/cosmos/evm/crypto/ethsecp256k1"
	"github.com/cosmos/evm/x/wauth/types"
)

func TestQueryParams(t *testing.T) {
	env := newTestEnv(t)
	q := NewQueryServer(env.K)
	ctx := env.CtxGo()

	t.Run("nil request", func(t *testing.T) {
		_, err := q.Params(ctx, nil)
		require.Error(t, err)
		st, ok := status.FromError(err)
		require.True(t, ok)
		require.Equal(t, codes.InvalidArgument, st.Code())
	})

	t.Run("default params", func(t *testing.T) {
		res, err := q.Params(ctx, &types.QueryParamsRequest{})
		require.NoError(t, err)
		def := types.DefaultParams()
		require.Equal(t, def.MaxValidWindowSeconds, res.Params.MaxValidWindowSeconds)
		require.Equal(t, def.NoncePruneGracePeriodSeconds, res.Params.NoncePruneGracePeriodSeconds)
		require.Empty(t, res.Params.EnabledDenoms)
	})

	t.Run("custom params round trip", func(t *testing.T) {
		p := types.NewParams(7200, 120, []string{"stake"})
		require.NoError(t, p.Validate())
		require.NoError(t, env.K.SetParams(env.Ctx, p))
		t.Cleanup(func() { require.NoError(t, env.K.SetParams(env.Ctx, types.DefaultParams())) })

		res, err := q.Params(ctx, &types.QueryParamsRequest{})
		require.NoError(t, err)
		require.True(t, res.Params.Equal(p))
		require.Equal(t, int64(7200), res.Params.MaxValidWindowSeconds)
		require.Equal(t, []string{"stake"}, res.Params.EnabledDenoms)
	})
}

func TestQueryNonceStatus(t *testing.T) {
	env := newTestEnv(t)
	q := NewQueryServer(env.K)
	ctx := env.CtxGo()
	nonce := env.randomNonce(t)
	coins := sdk.NewCoins(sdk.NewInt64Coin("stake", 1))

	t.Run("nil request", func(t *testing.T) {
		_, err := q.NonceStatus(ctx, nil)
		require.Error(t, err)
		st, _ := status.FromError(err)
		require.Equal(t, codes.InvalidArgument, st.Code())
	})

	t.Run("invalid from", func(t *testing.T) {
		_, err := q.NonceStatus(ctx, &types.QueryNonceStatusRequest{
			From:  "not-a-valid-bech32-address",
			Nonce: nonce.String(),
		})
		require.Error(t, err)
		st, _ := status.FromError(err)
		require.Equal(t, codes.InvalidArgument, st.Code())
	})

	t.Run("invalid nonce hex", func(t *testing.T) {
		_, err := q.NonceStatus(ctx, &types.QueryNonceStatusRequest{
			From:  env.Sender.String(),
			Nonce: "not-hex",
		})
		require.Error(t, err)
		st, _ := status.FromError(err)
		require.Equal(t, codes.InvalidArgument, st.Code())
	})

	t.Run("unused nonce", func(t *testing.T) {
		res, err := q.NonceStatus(ctx, &types.QueryNonceStatusRequest{
			From:  env.Sender.String(),
			Nonce: nonce.String(),
		})
		require.NoError(t, err)
		require.False(t, res.Used)
		require.Nil(t, res.Record)
	})

	t.Run("used nonce returns record", func(t *testing.T) {
		va, vb := env.validAuthWindow()
		auth := types.NewAuthorization(env.Sender, env.Receiver, coins, nonce, va, vb, testChainID, "")
		rec := env.K.NewNonceRecord(env.Ctx, auth)
		env.K.SetNonceRecord(env.Ctx, env.Sender, nonce, rec)

		res, err := q.NonceStatus(ctx, &types.QueryNonceStatusRequest{
			From:  env.Sender.String(),
			Nonce: nonce.String(),
		})
		require.NoError(t, err)
		require.True(t, res.Used)
		require.NotNil(t, res.Record)
		require.Equal(t, env.Sender.String(), res.Record.From)
		require.Equal(t, nonce.Bytes(), res.Record.Nonce)
	})

	t.Run("0x nonce prefix accepted", func(t *testing.T) {
		n2, err := types.GenerateNonce()
		require.NoError(t, err)
		res, err := q.NonceStatus(ctx, &types.QueryNonceStatusRequest{
			From:  env.Sender.String(),
			Nonce: "0x" + n2.String(),
		})
		require.NoError(t, err)
		require.False(t, res.Used)
	})
}

func TestQueryNonceRecords(t *testing.T) {
	env := newTestEnv(t)
	q := NewQueryServer(env.K)
	ctx := env.CtxGo()
	bt := env.Ctx.BlockTime()
	coins := sdk.NewCoins(sdk.NewInt64Coin("stake", 1))

	t.Run("nil request", func(t *testing.T) {
		_, err := q.NonceRecords(ctx, nil)
		require.Error(t, err)
		st, _ := status.FromError(err)
		require.Equal(t, codes.InvalidArgument, st.Code())
	})

	t.Run("invalid from", func(t *testing.T) {
		_, err := q.NonceRecords(ctx, &types.QueryNonceRecordsRequest{From: "bad"})
		require.Error(t, err)
		st, _ := status.FromError(err)
		require.Equal(t, codes.InvalidArgument, st.Code())
	})

	t.Run("empty when no records", func(t *testing.T) {
		res, err := q.NonceRecords(ctx, &types.QueryNonceRecordsRequest{
			From:            env.Sender.String(),
			IncludePrunable: true,
		})
		require.NoError(t, err)
		require.Empty(t, res.NonceRecords)
	})

	t.Run("include prunable false hides expired prune_after", func(t *testing.T) {
		nOld, err := types.GenerateNonce()
		require.NoError(t, err)
		nNew, err := types.GenerateNonce()
		require.NoError(t, err)

		va, vb := env.validAuthWindow()
		recOld := types.NonceRecord{
			From:       env.Sender.String(),
			Nonce:      nOld.Bytes(),
			ConsumedAt: bt,
			PruneAfter: bt.Add(-time.Hour),
		}
		env.K.SetNonceRecord(env.Ctx, env.Sender, nOld, recOld)

		authNew := types.NewAuthorization(env.Sender, env.Receiver, coins, nNew, va, vb, testChainID, "")
		recNew := env.K.NewNonceRecord(env.Ctx, authNew)
		env.K.SetNonceRecord(env.Ctx, env.Sender, nNew, recNew)

		res, err := q.NonceRecords(ctx, &types.QueryNonceRecordsRequest{
			From:            env.Sender.String(),
			IncludePrunable: false,
		})
		require.NoError(t, err)
		require.Len(t, res.NonceRecords, 1)
		require.Equal(t, nNew.Bytes(), res.NonceRecords[0].Nonce)
	})

	t.Run("include prunable true returns both", func(t *testing.T) {
		env2 := newTestEnv(t)
		q2 := NewQueryServer(env2.K)
		ctx2 := env2.CtxGo()
		bt2 := env2.Ctx.BlockTime()
		va, vb := env2.validAuthWindow()

		n1, err := types.GenerateNonce()
		require.NoError(t, err)
		n2, err := types.GenerateNonce()
		require.NoError(t, err)
		c := sdk.NewCoins(sdk.NewInt64Coin("stake", 1))

		recPast := types.NonceRecord{
			From:       env2.Sender.String(),
			Nonce:      n1.Bytes(),
			ConsumedAt: bt2,
			PruneAfter: bt2.Add(-30 * time.Minute),
		}
		env2.K.SetNonceRecord(env2.Ctx, env2.Sender, n1, recPast)

		auth2 := types.NewAuthorization(env2.Sender, env2.Receiver, c, n2, va, vb, testChainID, "")
		recFut := env2.K.NewNonceRecord(env2.Ctx, auth2)
		env2.K.SetNonceRecord(env2.Ctx, env2.Sender, n2, recFut)

		res, err := q2.NonceRecords(ctx2, &types.QueryNonceRecordsRequest{
			From:            env2.Sender.String(),
			IncludePrunable: true,
		})
		require.NoError(t, err)
		require.Len(t, res.NonceRecords, 2)
	})

	t.Run("pagination limit and offset", func(t *testing.T) {
		env3 := newTestEnv(t)
		q3 := NewQueryServer(env3.K)
		ctx3 := env3.CtxGo()
		va, vb := env3.validAuthWindow()
		c := sdk.NewCoins(sdk.NewInt64Coin("stake", 1))

		var nonces []types.Nonce
		for i := 0; i < 5; i++ {
			n, err := types.GenerateNonce()
			require.NoError(t, err)
			nonces = append(nonces, n)
			auth := types.NewAuthorization(env3.Sender, env3.Receiver, c, n, va, vb, testChainID, "")
			rec := env3.K.NewNonceRecord(env3.Ctx, auth)
			env3.K.SetNonceRecord(env3.Ctx, env3.Sender, n, rec)
		}

		page1, err := q3.NonceRecords(ctx3, &types.QueryNonceRecordsRequest{
			From:            env3.Sender.String(),
			IncludePrunable: true,
			Pagination:      &query.PageRequest{Offset: 0, Limit: 2},
		})
		require.NoError(t, err)
		require.Len(t, page1.NonceRecords, 2)
		require.NotNil(t, page1.Pagination)
		require.Equal(t, uint64(5), page1.Pagination.Total)
		require.NotEmpty(t, page1.Pagination.NextKey)

		page2, err := q3.NonceRecords(ctx3, &types.QueryNonceRecordsRequest{
			From:            env3.Sender.String(),
			IncludePrunable: true,
			Pagination:      &query.PageRequest{Offset: 4, Limit: 10},
		})
		require.NoError(t, err)
		require.Len(t, page2.NonceRecords, 1)

		emptyPage, err := q3.NonceRecords(ctx3, &types.QueryNonceRecordsRequest{
			From:            env3.Sender.String(),
			IncludePrunable: true,
			Pagination:      &query.PageRequest{Offset: 100, Limit: 5},
		})
		require.NoError(t, err)
		require.Empty(t, emptyPage.NonceRecords)
	})
}

func TestQueryValidateAuthorization(t *testing.T) {
	coins := sdk.NewCoins(sdk.NewInt64Coin("stake", 100))
	// single shared cosmos env for subtests that mutate state
	env := newCosmosTestEnv(t)
	q := NewQueryServer(env.K)
	ctx := env.CtxGo()

	t.Run("nil request", func(t *testing.T) {
		_, err := q.ValidateAuthorization(ctx, nil)
		require.Error(t, err)
		st, _ := status.FromError(err)
		require.Equal(t, codes.InvalidArgument, st.Code())
	})

	t.Run("zero value authorization", func(t *testing.T) {
		res, err := q.ValidateAuthorization(ctx, &types.QueryValidateAuthorizationRequest{
			Authorization: types.Authorization{},
			Signature:     []byte{1, 2, 3},
		})
		require.NoError(t, err)
		require.False(t, res.Valid)
		require.NotEmpty(t, res.Error)
	})

	t.Run("inactive not yet valid", func(t *testing.T) {
		nonce := env.randomNonce(t)
		bt := env.Ctx.BlockTime()
		auth := types.NewAuthorization(env.Sender, env.Receiver, coins, nonce,
			bt.Add(time.Hour), bt.Add(2*time.Hour), testChainID, "")
		sig := signCosmosAuthorization(t, env.CosmosPriv, auth)
		res, err := q.ValidateAuthorization(ctx, &types.QueryValidateAuthorizationRequest{
			Authorization: auth,
			Signature:     sig,
		})
		require.NoError(t, err)
		require.False(t, res.Valid)
		require.Contains(t, res.Error, "not valid until")
	})

	t.Run("inactive expired", func(t *testing.T) {
		nonce := env.randomNonce(t)
		bt := env.Ctx.BlockTime()
		auth := types.NewAuthorization(env.Sender, env.Receiver, coins, nonce,
			bt.Add(-4*time.Hour), bt.Add(-2*time.Hour), testChainID, "")
		sig := signCosmosAuthorization(t, env.CosmosPriv, auth)
		res, err := q.ValidateAuthorization(ctx, &types.QueryValidateAuthorizationRequest{
			Authorization: auth,
			Signature:     sig,
		})
		require.NoError(t, err)
		require.False(t, res.Valid)
		require.Contains(t, res.Error, "expired")
	})

	t.Run("nonce already used", func(t *testing.T) {
		nonce := env.randomNonce(t)
		va, vb := env.validAuthWindow()
		auth := types.NewAuthorization(env.Sender, env.Receiver, coins, nonce, va, vb, testChainID, "")
		rec := env.K.NewNonceRecord(env.Ctx, auth)
		env.K.SetNonceRecord(env.Ctx, env.Sender, nonce, rec)
		sig := signCosmosAuthorization(t, env.CosmosPriv, auth)
		res, err := q.ValidateAuthorization(ctx, &types.QueryValidateAuthorizationRequest{
			Authorization: auth,
			Signature:     sig,
		})
		require.NoError(t, err)
		require.False(t, res.Valid)
		require.Contains(t, res.Error, "already consumed")
	})

	t.Run("chain id mismatch", func(t *testing.T) {
		nonce := env.randomNonce(t)
		va, vb := env.validAuthWindow()
		auth := types.NewAuthorization(env.Sender, env.Receiver, coins, nonce, va, vb, "other-chain", "")
		sig := signCosmosAuthorization(t, env.CosmosPriv, auth)
		res, err := q.ValidateAuthorization(ctx, &types.QueryValidateAuthorizationRequest{
			Authorization: auth,
			Signature:     sig,
		})
		require.NoError(t, err)
		require.False(t, res.Valid)
		require.Contains(t, res.Error, "chain_id")
	})

	t.Run("denom not allowed", func(t *testing.T) {
		p := types.NewParams(3600, 600, []string{"uatom"})
		require.NoError(t, env.K.SetParams(env.Ctx, p))
		t.Cleanup(func() { require.NoError(t, env.K.SetParams(env.Ctx, types.DefaultParams())) })

		nonce := env.randomNonce(t)
		va, vb := env.validAuthWindow()
		auth := types.NewAuthorization(env.Sender, env.Receiver, coins, nonce, va, vb, testChainID, "")
		sig := signCosmosAuthorization(t, env.CosmosPriv, auth)
		res, err := q.ValidateAuthorization(ctx, &types.QueryValidateAuthorizationRequest{
			Authorization: auth,
			Signature:     sig,
		})
		require.NoError(t, err)
		require.False(t, res.Valid)
		require.Contains(t, res.Error, "denom")
	})

	t.Run("unknown sender account", func(t *testing.T) {
		other := sdk.AccAddress(secp256k1.GenPrivKey().PubKey().Address())
		nonce := env.randomNonce(t)
		va, vb := env.validAuthWindow()
		auth := types.NewAuthorization(other, env.Receiver, coins, nonce, va, vb, testChainID, "")
		// Signature irrelevant — fails before verify
		res, err := q.ValidateAuthorization(ctx, &types.QueryValidateAuthorizationRequest{
			Authorization: auth,
			Signature:     []byte{1, 2, 3},
		})
		require.NoError(t, err)
		require.False(t, res.Valid)
		require.Contains(t, res.Error, "does not exist")
	})

	t.Run("sender without pubkey", func(t *testing.T) {
		otherPriv := secp256k1.GenPrivKey()
		other := sdk.AccAddress(otherPriv.PubKey().Address())
		env.Acc.SetAccount(other, authtypes.NewBaseAccountWithAddress(other))
		t.Cleanup(func() { env.Acc.SetAccount(other, nil) })

		nonce := env.randomNonce(t)
		va, vb := env.validAuthWindow()
		auth := types.NewAuthorization(other, env.Receiver, coins, nonce, va, vb, testChainID, "")
		digest, err := types.AuthorizationSignBytes(auth)
		require.NoError(t, err)
		sig, err := otherPriv.Sign(digest)
		require.NoError(t, err)

		res, err := q.ValidateAuthorization(ctx, &types.QueryValidateAuthorizationRequest{
			Authorization: auth,
			Signature:     sig,
		})
		require.NoError(t, err)
		require.False(t, res.Valid)
		require.Contains(t, res.Error, "no public key")
	})

	t.Run("wrong signature for on-chain pubkey", func(t *testing.T) {
		nonce := env.randomNonce(t)
		va, vb := env.validAuthWindow()
		auth := types.NewAuthorization(env.Sender, env.Receiver, coins, nonce, va, vb, testChainID, "")
		// Eth personal_sign-style bytes do not verify via cosmos secp256k1.VerifySignature(digest, sig).
		ethPriv, err := ethsecp256k1.GenerateKey()
		require.NoError(t, err)
		digest, err := types.AuthorizationSignBytes(auth)
		require.NoError(t, err)
		sig, err := ethPriv.Sign(accounts.TextHash(digest))
		require.NoError(t, err)

		res, err := q.ValidateAuthorization(ctx, &types.QueryValidateAuthorizationRequest{
			Authorization: auth,
			Signature:     sig,
		})
		require.NoError(t, err)
		require.False(t, res.Valid)
		require.Contains(t, res.Error, "signature verification failed")
	})

	t.Run("blocked recipient", func(t *testing.T) {
		env.Bank.SetBlocked(env.Receiver, true)
		t.Cleanup(func() { env.Bank.SetBlocked(env.Receiver, false) })

		nonce := env.randomNonce(t)
		va, vb := env.validAuthWindow()
		auth := types.NewAuthorization(env.Sender, env.Receiver, coins, nonce, va, vb, testChainID, "")
		sig := signCosmosAuthorization(t, env.CosmosPriv, auth)
		res, err := q.ValidateAuthorization(ctx, &types.QueryValidateAuthorizationRequest{
			Authorization: auth,
			Signature:     sig,
		})
		require.NoError(t, err)
		require.False(t, res.Valid)
		require.Contains(t, res.Error, "blocked")
	})

	t.Run("insufficient spendable balance", func(t *testing.T) {
		lowBal := newCosmosTestEnv(t)
		qLow := NewQueryServer(lowBal.K)
		ctxLow := lowBal.CtxGo()
		require.NoError(t, lowBal.K.SetParams(lowBal.Ctx, types.DefaultParams()))
		lowBal.Bank.SetBalance(lowBal.Sender, sdk.NewCoins(sdk.NewInt64Coin("stake", 10)))

		nonce := lowBal.randomNonce(t)
		va, vb := lowBal.validAuthWindow()
		large := sdk.NewCoins(sdk.NewInt64Coin("stake", 1_000_000))
		auth := types.NewAuthorization(lowBal.Sender, lowBal.Receiver, large, nonce, va, vb, testChainID, "")
		sig := signCosmosAuthorization(t, lowBal.CosmosPriv, auth)
		res, err := qLow.ValidateAuthorization(ctxLow, &types.QueryValidateAuthorizationRequest{
			Authorization: auth,
			Signature:     sig,
		})
		require.NoError(t, err)
		require.False(t, res.Valid)
		require.Contains(t, res.Error, "insufficient")
	})

	t.Run("success cosmos signature", func(t *testing.T) {
		okEnv := newCosmosTestEnv(t)
		qOk := NewQueryServer(okEnv.K)
		ctxOk := okEnv.CtxGo()
		nonce := okEnv.randomNonce(t)
		va, vb := okEnv.validAuthWindow()
		auth := types.NewAuthorization(okEnv.Sender, okEnv.Receiver, coins, nonce, va, vb, testChainID, "")
		sig := signCosmosAuthorization(t, okEnv.CosmosPriv, auth)
		res, err := qOk.ValidateAuthorization(ctxOk, &types.QueryValidateAuthorizationRequest{
			Authorization: auth,
			Signature:     sig,
		})
		require.NoError(t, err)
		require.True(t, res.Valid)
		require.Empty(t, res.Error)
		require.Equal(t, estimatedTransferGas, res.EstimatedGas)
	})
}
