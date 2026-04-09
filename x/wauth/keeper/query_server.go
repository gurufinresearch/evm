package keeper

import (
	"context"
	"encoding/hex"
	"strings"

	errorsmod "cosmossdk.io/errors"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	sdk "github.com/cosmos/cosmos-sdk/types"
	"github.com/cosmos/cosmos-sdk/types/query"

	"github.com/cosmos/evm/x/wauth/types"
)

// queryServer implements types.QueryServer.
type queryServer struct {
	Keeper
}

// NewQueryServer returns a types.QueryServer backed by this keeper.
func NewQueryServer(k Keeper) types.QueryServer {
	return &queryServer{Keeper: k}
}

// estimatedTransferGas is a conservative constant gas estimate returned by
// ValidateAuthorization. It approximates the gas consumed by a single
// MsgTransferWithAuthorization including KVStore writes and bank.SendCoins.
// Facilitators should add a safety margin when building batched transactions.
const estimatedTransferGas = uint64(80_000)

// ── Params ────────────────────────────────────────────────────────────────────

func (q queryServer) Params(
	ctx context.Context,
	req *types.QueryParamsRequest,
) (*types.QueryParamsResponse, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "nil request")
	}
	return &types.QueryParamsResponse{Params: q.GetParams(ctx)}, nil
}

// ── NonceStatus ───────────────────────────────────────────────────────────────

// NonceStatus checks whether a specific (from, nonce) pair has been consumed.
// Facilitators should call this before batching an authorization to avoid
// submitting a transaction that will fail at the replay gate.
func (q queryServer) NonceStatus(
	ctx context.Context,
	req *types.QueryNonceStatusRequest,
) (*types.QueryNonceStatusResponse, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "nil request")
	}

	fromAddr, err := sdk.AccAddressFromBech32(req.From)
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument,
			"invalid from address %q: %v", req.From, err)
	}

	nonce, err := parseNonceParam(req.Nonce)
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument,
			"invalid nonce %q: %v", req.Nonce, err)
	}

	record, found := q.GetNonceRecord(ctx, fromAddr, nonce)
	if !found {
		return &types.QueryNonceStatusResponse{Used: false}, nil
	}

	return &types.QueryNonceStatusResponse{
		Used:   true,
		Record: &record,
	}, nil
}

// ── NonceRecords ──────────────────────────────────────────────────────────────

// NonceRecords returns all consumed NonceRecords for a given sender address,
// with optional pagination and prunable-record filtering.
func (q queryServer) NonceRecords(
	ctx context.Context,
	req *types.QueryNonceRecordsRequest,
) (*types.QueryNonceRecordsResponse, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "nil request")
	}

	fromAddr, err := sdk.AccAddressFromBech32(req.From)
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument,
			"invalid from address %q: %v", req.From, err)
	}

	sdkCtx := sdk.UnwrapSDKContext(ctx)
	blockTime := sdkCtx.BlockTime()

	// Collect matching records for pagination.
	var all []types.NonceRecord
	q.IterateNonceRecordsByAddress(ctx, fromAddr, func(r types.NonceRecord) bool {
		// Filter prunable records unless explicitly requested.
		if !req.IncludePrunable && !r.PruneAfter.After(blockTime) {
			return false
		}
		all = append(all, r)
		return false
	})

	// Manual pagination over the collected slice.
	// We collect first because the store iterator cannot be seeked arbitrarily.
	start, end := 0, len(all)
	var pageRes *query.PageResponse

	if req.Pagination != nil {
		pg := req.Pagination
		if pg.Offset > 0 {
			start = int(pg.Offset)
		}
		if pg.Limit > 0 && start+int(pg.Limit) < end {
			end = start + int(pg.Limit)
		}
		pageRes = &query.PageResponse{
			Total: uint64(len(all)),
		}
		if end < len(all) {
			pageRes.NextKey = []byte("next") // sentinel; real impl would use a cursor
		}
	}

	if start >= len(all) {
		return &types.QueryNonceRecordsResponse{
			NonceRecords: []types.NonceRecord{},
			Pagination:   pageRes,
		}, nil
	}

	return &types.QueryNonceRecordsResponse{
		NonceRecords: all[start:end],
		Pagination:   pageRes,
	}, nil
}

// ── ValidateAuthorization ─────────────────────────────────────────────────────

// ValidateAuthorization is a stateless + stateful dry-run that simulates what
// MsgTransferWithAuthorization would do without writing any state.
//
// Use this for pre-screening: a facilitator building a batch can call this for
// each candidate authorization and only include ones that return valid == true.
//
// Checks performed (in the same order as MsgServer):
//  1. Stateless field validation (addresses, coins, nonce size, window, chain_id).
//  2. Time-bounds check against current block time.
//  3. Nonce uniqueness (not already consumed in KVStore).
//  4. Param-dependent validation (chain ID, max window, denom allowlist).
//  5. Signature verification.
//  6. Blocked-address check on recipient.
//  7. Spendable balance check (not in MsgServer path but useful here).
func (q queryServer) ValidateAuthorization(
	ctx context.Context,
	req *types.QueryValidateAuthorizationRequest,
) (*types.QueryValidateAuthorizationResponse, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "nil request")
	}

	sdkCtx := sdk.UnwrapSDKContext(ctx)
	auth := req.Authorization

	respond := func(err error) (*types.QueryValidateAuthorizationResponse, error) {
		if err != nil {
			return &types.QueryValidateAuthorizationResponse{
				Valid: false,
				Error: err.Error(),
			}, nil
		}
		return &types.QueryValidateAuthorizationResponse{
			Valid:        true,
			EstimatedGas: estimatedTransferGas,
		}, nil
	}

	// 1. Stateless.
	if err := auth.ValidateBasic(); err != nil {
		return respond(err)
	}

	// 2. Time bounds.
	if !auth.IsActive(sdkCtx.BlockTime()) {
		return respond(auth.TimeBoundsError(sdkCtx.BlockTime()))
	}

	// 3. Nonce uniqueness.
	fromAddr := auth.GetFromAddress()
	nonce, err := types.NonceFromBytes(auth.Nonce)
	if err != nil {
		return respond(errorsmod.Wrap(types.ErrInvalidNonce, err.Error()))
	}
	if q.HasNonce(ctx, fromAddr, nonce) {
		return respond(errorsmod.Wrapf(types.ErrNonceAlreadyUsed,
			"nonce %s already consumed for %s", nonce.String(), auth.From))
	}

	// 4. Params.
	params := q.GetParams(ctx)
	if err := auth.ValidateWithParams(params, sdkCtx.ChainID()); err != nil {
		return respond(err)
	}

	// 5. Signature.
	account := q.accountKeeper.GetAccount(ctx, fromAddr)
	if account == nil {
		return respond(errorsmod.Wrapf(types.ErrInvalidSignature,
			"sender account %s does not exist", auth.From))
	}
	pubKey := account.GetPubKey()
	if pubKey == nil {
		return respond(errorsmod.Wrapf(types.ErrInvalidSignature,
			"sender %s has no public key on-chain", auth.From))
	}
	digest, err := types.AuthorizationSignBytes(auth)
	if err != nil {
		return respond(errorsmod.Wrap(types.ErrInvalidSignature, err.Error()))
	}
	if !pubKey.VerifySignature(digest, req.Signature) {
		return respond(errorsmod.Wrap(types.ErrInvalidSignature,
			"signature verification failed"))
	}

	// 6. Blocked address.
	toAddr := auth.GetToAddress()
	if q.bankKeeper.BlockedAddr(toAddr) {
		return respond(errorsmod.Wrapf(types.ErrInvalidAuthorization,
			"recipient %s is a blocked address", auth.To))
	}

	// 7. Spendable balance (informational — MsgServer relies on bank.SendCoins
	//    to enforce this, but surfacing it here gives better UX).
	spendable := q.bankKeeper.SpendableCoins(ctx, fromAddr)
	for _, coin := range auth.Coins {
		if spendable.AmountOf(coin.Denom).LT(coin.Amount) {
			return respond(errorsmod.Wrapf(types.ErrInvalidAuthorization,
				"sender %s has insufficient %s balance: need %s, have %s",
				auth.From, coin.Denom, coin.Amount, spendable.AmountOf(coin.Denom)))
		}
	}

	return respond(nil)
}

// ── internal helpers ──────────────────────────────────────────────────────────

// parseNonceParam decodes a nonce from the query parameter string.
// Accepts both plain hex (64 chars) and 0x-prefixed hex.
func parseNonceParam(s string) (types.Nonce, error) {
	s = strings.TrimPrefix(s, "0x")
	b, err := hex.DecodeString(s)
	if err != nil {
		return types.Nonce{}, err
	}
	return types.NonceFromBytes(b)
}
