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

type queryServer struct {
	Keeper
}

func NewQueryServer(k Keeper) types.QueryServer {
	return &queryServer{Keeper: k}
}

// Rough gas hint for one MsgTransferWithAuthorization (relayers should pad).
const estimatedTransferGas = uint64(80_000)

func (q queryServer) Params(
	ctx context.Context,
	req *types.QueryParamsRequest,
) (*types.QueryParamsResponse, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "nil request")
	}
	return &types.QueryParamsResponse{Params: q.GetParams(ctx)}, nil
}

// NonceStatus returns whether a nonce is already spent for from.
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

// NonceRecords lists nonce history for from with optional prunable filter and paging.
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

	var all []types.NonceRecord
	q.IterateNonceRecordsByAddress(ctx, fromAddr, func(r types.NonceRecord) bool {
		if !req.IncludePrunable && !r.PruneAfter.After(blockTime) {
			return false
		}
		all = append(all, r)
		return false
	})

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
			pageRes.NextKey = []byte("next")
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

// ValidateAuthorization dry-runs MsgTransferWithAuthorization checks plus spendable balance.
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

	if err := auth.ValidateBasic(); err != nil {
		return respond(err)
	}

	if !auth.IsActive(sdkCtx.BlockTime()) {
		return respond(auth.TimeBoundsError(sdkCtx.BlockTime()))
	}

	fromAddr := auth.GetFromAddress()
	nonce, err := types.NonceFromBytes(auth.Nonce)
	if err != nil {
		return respond(errorsmod.Wrap(types.ErrInvalidNonce, err.Error()))
	}
	if q.HasNonce(ctx, fromAddr, nonce) {
		return respond(errorsmod.Wrapf(types.ErrNonceAlreadyUsed,
			"nonce %s already consumed for %s", nonce.String(), auth.From))
	}

	params := q.GetParams(ctx)
	if err := auth.ValidateWithParams(params, sdkCtx.ChainID()); err != nil {
		return respond(err)
	}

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

	toAddr := auth.GetToAddress()
	if q.bankKeeper.BlockedAddr(toAddr) {
		return respond(errorsmod.Wrapf(types.ErrInvalidAuthorization,
			"recipient %s is a blocked address", auth.To))
	}

	// Spendable balance check (Msg path relies on SendCoins).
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

// parseNonceParam decodes hex nonce args (optional 0x).
func parseNonceParam(s string) (types.Nonce, error) {
	s = strings.TrimPrefix(s, "0x")
	b, err := hex.DecodeString(s)
	if err != nil {
		return types.Nonce{}, err
	}
	return types.NonceFromBytes(b)
}
