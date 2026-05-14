package keeper

import (
	"context"
	"encoding/hex"
	"fmt"
	"time"

	errorsmod "cosmossdk.io/errors"
	sdk "github.com/cosmos/cosmos-sdk/types"
	sdkerrors "github.com/cosmos/cosmos-sdk/types/errors"
	govtypes "github.com/cosmos/cosmos-sdk/x/gov/types"

	"github.com/cosmos/evm/crypto/ethsecp256k1"
	"github.com/cosmos/evm/x/wauth/types"
)

type msgServer struct {
	Keeper
}

func NewMsgServer(k Keeper) types.MsgServer {
	return &msgServer{Keeper: k}
}

// TransferWithAuthorization settles a signed authorization (facilitator is tx signer).
func (s msgServer) TransferWithAuthorization(
	ctx context.Context,
	req *types.MsgTransferWithAuthorization,
) (*types.MsgTransferWithAuthorizationResponse, error) {
	if req == nil {
		return nil, errorsmod.Wrap(sdkerrors.ErrInvalidRequest, "nil request")
	}

	sdkCtx := sdk.UnwrapSDKContext(ctx)

	if err := req.ValidateBasic(); err != nil {
		return nil, err
	}
	auth := req.Authorization

	if !auth.IsActive(sdkCtx.BlockTime()) {
		return nil, auth.TimeBoundsError(sdkCtx.BlockTime())
	}

	fromAddr := auth.GetFromAddress()
	nonce, err := types.NonceFromBytes(auth.Nonce)
	if err != nil {
		return nil, errorsmod.Wrap(types.ErrInvalidNonce, err.Error())
	}
	if s.HasNonce(ctx, fromAddr, nonce) {
		return nil, errorsmod.Wrapf(types.ErrNonceAlreadyUsed,
			"nonce %s has already been consumed for sender %s",
			nonce.String(), auth.From)
	}

	params := s.GetParams(ctx)
	if err := auth.ValidateWithParams(params, sdkCtx.ChainID()); err != nil {
		return nil, err
	}

	if err := s.verifySenderSignature(ctx, auth, req.Signature); err != nil {
		return nil, err
	}

	toAddr := auth.GetToAddress()
	if s.bankKeeper.BlockedAddr(toAddr) {
		return nil, errorsmod.Wrapf(sdkerrors.ErrUnauthorized,
			"recipient address %s is blocked from receiving funds", auth.To)
	}

	if err := s.bankKeeper.SendCoins(ctx, fromAddr, toAddr, auth.Coins); err != nil {
		return nil, errorsmod.Wrap(err, "bank.SendCoins failed")
	}

	record := s.NewNonceRecord(ctx, auth)
	s.SetNonceRecord(ctx, fromAddr, nonce, record)

	sdkCtx.EventManager().EmitEvent(sdk.NewEvent(
		types.EventTypeAuthorizationUsed,
		sdk.NewAttribute(types.AttributeKeyFrom, auth.From),
		sdk.NewAttribute(types.AttributeKeyTo, auth.To),
		sdk.NewAttribute(types.AttributeKeyNonce, nonce.String()),
		sdk.NewAttribute(types.AttributeKeyCoins, auth.Coins.String()),
		sdk.NewAttribute(types.AttributeKeyFacilitator, req.Facilitator),
		sdk.NewAttribute(types.AttributeKeyValidBefore, auth.ValidBefore.UTC().Format("2006-01-02T15:04:05Z")),
	))

	return &types.MsgTransferWithAuthorizationResponse{
		From:     auth.From,
		To:       auth.To,
		NonceHex: nonce.String(),
	}, nil
}

// MultiTransferWithAuthorization runs a batch: each item is validated and executed
// separately; failures are reported in the response without failing the message.
func (s msgServer) MultiTransferWithAuthorization(
	ctx context.Context,
	req *types.MsgMultiTransferWithAuthorization,
) (*types.MsgMultiTransferWithAuthorizationResponse, error) {
	if req == nil {
		return nil, errorsmod.Wrap(sdkerrors.ErrInvalidRequest, "nil request")
	}

	sdkCtx := sdk.UnwrapSDKContext(ctx)

	if err := req.ValidateBasic(); err != nil {
		return nil, err
	}

	params := s.GetParams(ctx)
	chainID := sdkCtx.ChainID()
	blockTime := sdkCtx.BlockTime()

	results := make([]types.AuthorizationResult, 0, len(req.Items))
	var successCount uint32

	for idx := range req.Items {
		item := req.Items[idx]

		out := types.AuthorizationResult{
			Authorization: item,
			Success:       false,
			Error:         "",
		}

		var nonce types.Nonce
		err := func() error {
			auth := item.Authorization
			if err := auth.ValidateBasic(); err != nil {
				return errorsmod.Wrapf(err, "item %d", idx)
			}
			if !auth.IsActive(blockTime) {
				return errorsmod.Wrapf(auth.TimeBoundsError(blockTime), "item %d", idx)
			}
			fromAddr := auth.GetFromAddress()
			n, err := types.NonceFromBytes(auth.Nonce)
			if err != nil {
				return errorsmod.Wrapf(types.ErrInvalidNonce, "item %d: %s", idx, err.Error())
			}
			// reuse the nonce outside the function
			nonce = n

			if s.HasNonce(ctx, fromAddr, nonce) {
				return errorsmod.Wrapf(types.ErrNonceAlreadyUsed,
					"item %d: nonce %s already consumed for sender %s",
					idx, nonce.String(), auth.From)
			}
			if err := auth.ValidateWithParams(params, chainID); err != nil {
				return errorsmod.Wrapf(err, "item %d", idx)
			}
			if err := s.verifySenderSignature(ctx, auth, item.Signature); err != nil {
				return errorsmod.Wrapf(err, "item %d", idx)
			}
			toAddr := auth.GetToAddress()
			if s.bankKeeper.BlockedAddr(toAddr) {
				return errorsmod.Wrapf(sdkerrors.ErrUnauthorized,
					"item %d: recipient address %s is blocked from receiving funds", idx, auth.To)
			}
			if err := s.bankKeeper.SendCoins(ctx, fromAddr, toAddr, auth.Coins); err != nil {
				return errorsmod.Wrapf(err, "item %d: bank.SendCoins", idx)
			}
			record := s.NewNonceRecord(ctx, auth)
			s.SetNonceRecord(ctx, fromAddr, nonce, record)

			sdkCtx.EventManager().EmitEvent(sdk.NewEvent(
				types.EventTypeAuthorizationUsed,
				sdk.NewAttribute(types.AttributeKeyFrom, auth.From),
				sdk.NewAttribute(types.AttributeKeyTo, auth.To),
				sdk.NewAttribute(types.AttributeKeyNonce, nonce.String()),
				sdk.NewAttribute(types.AttributeKeyCoins, auth.Coins.String()),
				sdk.NewAttribute(types.AttributeKeyFacilitator, req.Facilitator),
				sdk.NewAttribute(types.AttributeKeyValidBefore, auth.ValidBefore.UTC().Format("2006-01-02T15:04:05Z")),
			))
			return nil
		}()

		if err != nil {
			out.Error = err.Error()
			sdkCtx.EventManager().EmitEvent(sdk.NewEvent(
				types.EventTypeAuthorizationFailed,
				sdk.NewAttribute(types.AttributeKeyFrom, item.Authorization.From),
				sdk.NewAttribute(types.AttributeKeyTo, item.Authorization.To),
				sdk.NewAttribute(types.AttributeKeyNonce, nonce.String()),
				sdk.NewAttribute(types.AttributeKeyCoins, item.Authorization.Coins.String()),
				sdk.NewAttribute(types.AttributeKeyFacilitator, req.Facilitator),
				sdk.NewAttribute(types.AttributeKeyValidBefore, item.Authorization.ValidBefore.UTC().Format("2006-01-02T15:04:05Z")),
				sdk.NewAttribute(types.AttributeKeyError, err.Error()),
			))
		} else {
			out.Success = true
			successCount++
		}
		results = append(results, out)
	}

	return &types.MsgMultiTransferWithAuthorizationResponse{
		SuccessCount: successCount,
		Results:      results,
	}, nil
}

// ReceiveWithAuthorization is the recipient-signed pull flow.
func (s msgServer) ReceiveWithAuthorization(
	ctx context.Context,
	req *types.MsgReceiveWithAuthorization,
) (*types.MsgReceiveWithAuthorizationResponse, error) {
	if req == nil {
		return nil, errorsmod.Wrap(sdkerrors.ErrInvalidRequest, "nil request")
	}

	sdkCtx := sdk.UnwrapSDKContext(ctx)

	if err := req.ValidateBasic(); err != nil {
		return nil, err
	}
	auth := req.Authorization

	if !auth.IsActive(sdkCtx.BlockTime()) {
		return nil, auth.TimeBoundsError(sdkCtx.BlockTime())
	}

	fromAddr := auth.GetFromAddress()
	nonce, err := types.NonceFromBytes(auth.Nonce)
	if err != nil {
		return nil, errorsmod.Wrap(types.ErrInvalidNonce, err.Error())
	}
	if s.HasNonce(ctx, fromAddr, nonce) {
		return nil, errorsmod.Wrapf(types.ErrNonceAlreadyUsed,
			"nonce %s has already been consumed for sender %s",
			nonce.String(), auth.From)
	}

	params := s.GetParams(ctx)
	if err := auth.ValidateWithParams(params, sdkCtx.ChainID()); err != nil {
		return nil, err
	}

	if err := s.verifySenderSignature(ctx, auth, req.Signature); err != nil {
		return nil, err
	}

	toAddr := auth.GetToAddress()
	if s.bankKeeper.BlockedAddr(toAddr) {
		return nil, errorsmod.Wrapf(sdkerrors.ErrUnauthorized,
			"recipient address %s is blocked", auth.To)
	}

	if err := s.bankKeeper.SendCoins(ctx, fromAddr, toAddr, auth.Coins); err != nil {
		return nil, errorsmod.Wrap(err, "bank.SendCoins failed")
	}

	record := s.NewNonceRecord(ctx, auth)
	s.SetNonceRecord(ctx, fromAddr, nonce, record)

	sdkCtx.EventManager().EmitEvent(sdk.NewEvent(
		types.EventTypeAuthorizationUsed,
		sdk.NewAttribute(types.AttributeKeyFrom, auth.From),
		sdk.NewAttribute(types.AttributeKeyTo, auth.To),
		sdk.NewAttribute(types.AttributeKeyNonce, nonce.String()),
		sdk.NewAttribute(types.AttributeKeyCoins, auth.Coins.String()),
		sdk.NewAttribute(types.AttributeKeyValidBefore, auth.ValidBefore.UTC().Format("2006-01-02T15:04:05Z")),
	))

	return &types.MsgReceiveWithAuthorizationResponse{
		From:     auth.From,
		To:       auth.To,
		NonceHex: nonce.String(),
	}, nil
}

// CancelAuthorization records a nonce as used without a transfer (sender signs tx).
func (s msgServer) CancelAuthorization(
	ctx context.Context,
	req *types.MsgCancelAuthorization,
) (*types.MsgCancelAuthorizationResponse, error) {
	if req == nil {
		return nil, errorsmod.Wrap(sdkerrors.ErrInvalidRequest, "nil request")
	}

	if err := req.ValidateBasic(); err != nil {
		return nil, err
	}

	senderAddr, err := sdk.AccAddressFromBech32(req.Sender)
	if err != nil {
		return nil, errorsmod.Wrapf(sdkerrors.ErrInvalidAddress,
			"invalid sender address: %s", err)
	}

	nonce, err := types.NonceFromBytes(req.Nonce)
	if err != nil {
		return nil, errorsmod.Wrap(types.ErrInvalidNonce, err.Error())
	}

	if s.HasNonce(ctx, senderAddr, nonce) {
		return nil, errorsmod.Wrapf(types.ErrNonceAlreadyUsed,
			"nonce %s is already consumed for sender %s — nothing to cancel",
			nonce.String(), req.Sender)
	}

	sdkCtx := sdk.UnwrapSDKContext(ctx)
	params := s.GetParams(ctx)

	maxWindow := time.Duration(params.MaxValidWindowSeconds+params.NoncePruneGracePeriodSeconds) * time.Second
	pruneAfter := sdkCtx.BlockTime().Add(maxWindow)

	record := types.NonceRecord{
		From:       req.Sender,
		Nonce:      nonce.Bytes(),
		ConsumedAt: sdkCtx.BlockTime(),
		PruneAfter: pruneAfter,
	}
	s.SetNonceRecord(ctx, senderAddr, nonce, record)

	sdkCtx.EventManager().EmitEvent(sdk.NewEvent(
		types.EventTypeAuthorizationCancelled,
		sdk.NewAttribute(types.AttributeKeyFrom, req.Sender),
		sdk.NewAttribute(types.AttributeKeyNonce, nonce.String()),
	))

	return &types.MsgCancelAuthorizationResponse{
		NonceHex: nonce.String(),
	}, nil
}

// UpdateParams updates module params (authority must match keeper.authority).
func (s msgServer) UpdateParams(
	ctx context.Context,
	req *types.MsgUpdateParams,
) (*types.MsgUpdateParamsResponse, error) {
	if req == nil {
		return nil, errorsmod.Wrap(sdkerrors.ErrInvalidRequest, "nil request")
	}

	if req.Authority != s.authority {
		return nil, errorsmod.Wrapf(govtypes.ErrInvalidSigner,
			"invalid authority: expected %s, got %s", s.authority, req.Authority)
	}

	if err := req.Params.Validate(); err != nil {
		return nil, errorsmod.Wrap(sdkerrors.ErrInvalidRequest, err.Error())
	}

	if err := s.SetParams(ctx, req.Params); err != nil {
		return nil, err
	}

	sdk.UnwrapSDKContext(ctx).EventManager().EmitEvent(sdk.NewEvent(
		types.EventTypeParamsUpdated,
		sdk.NewAttribute("authority", req.Authority),
	))

	return &types.MsgUpdateParamsResponse{}, nil
}

// verifySenderSignature checks the auth signature against the from account pubkey.
func (s msgServer) verifySenderSignature(
	ctx context.Context,
	auth types.Authorization,
	sig []byte,
) error {
	fromAddr := auth.GetFromAddress()
	account := s.accountKeeper.GetAccount(ctx, fromAddr)
	if account == nil {
		return errorsmod.Wrapf(sdkerrors.ErrUnknownAddress,
			"sender account %s does not exist", auth.From)
	}

	pubKey := account.GetPubKey()
	if pubKey == nil {
		return errorsmod.Wrapf(types.ErrInvalidSignature,
			"sender %s has no public key on-chain; they must send at least one transaction first",
			auth.From)
	}

	digest, err := types.AuthorizationSignBytes(auth)
	if err != nil {
		return errorsmod.Wrap(types.ErrInvalidSignature,
			fmt.Sprintf("failed to compute signing digest: %v", err))
	}

	sigForVerify := ethsecp256k1.PrepareCompactSignature(sig)
	if len(sigForVerify) != 64 {
		return errorsmod.Wrapf(types.ErrInvalidSignature,
			"invalid signature length for sender %s (nonce %s): want 64 or 65 bytes, got %d",
			auth.From, hex.EncodeToString(auth.Nonce), len(sig))
	}

	if pubKey.VerifySignature(digest, sigForVerify) {
		return nil
	}

	if ethPub, ok := pubKey.(*ethsecp256k1.PubKey); ok &&
		ethsecp256k1.VerifyPersonalSign(ethPub.Key, digest, sigForVerify) {
		return nil
	}

	return errorsmod.Wrapf(types.ErrInvalidSignature,
		"signature verification failed for sender %s (nonce %s)",
		auth.From, hex.EncodeToString(auth.Nonce))
}
