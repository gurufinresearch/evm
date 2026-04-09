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

// msgServer implements types.MsgServer.
type msgServer struct {
	Keeper
}

// NewMsgServer returns a types.MsgServer backed by this keeper.
func NewMsgServer(k Keeper) types.MsgServer {
	return &msgServer{Keeper: k}
}

// ── TransferWithAuthorization ─────────────────────────────────────────────────

// TransferWithAuthorization executes a token transfer authorised by an
// off-chain signed payload. The facilitator (tx signer) pays gas; the sender's
// account sequence is never touched.
//
// Validation order (fail-fast, cheapest checks first):
//  1. Decode and stateless-validate the Authorization.
//  2. Check block_time ∈ [valid_after, valid_before)  — time-bounds gate.
//  3. Check nonce not already in KVStore               — replay gate.
//  4. Validate against module Params (chain ID, window, denoms).
//  5. Verify sender's secp256k1 signature.
//  6. Check recipient is not a blocked address.
//  7. Execute bank.SendCoins.
//  8. Write NonceRecord + prune-index entry.
//  9. Emit EventTypeAuthorizationUsed.
func (s msgServer) TransferWithAuthorization(
	ctx context.Context,
	req *types.MsgTransferWithAuthorization,
) (*types.MsgTransferWithAuthorizationResponse, error) {
	if req == nil {
		return nil, errorsmod.Wrap(sdkerrors.ErrInvalidRequest, "nil request")
	}

	sdkCtx := sdk.UnwrapSDKContext(ctx)

	// 1. Stateless validation.
	if err := req.ValidateBasic(); err != nil {
		return nil, err
	}
	auth := req.Authorization

	// 2. Time-bounds gate — must run before nonce check so expired auths
	//    are rejected without touching KVStore state.
	if !auth.IsActive(sdkCtx.BlockTime()) {
		return nil, auth.TimeBoundsError(sdkCtx.BlockTime())
	}

	// 3. Replay gate — O(1) KVStore Has.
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

	// 4. Param-dependent validation (chain ID, max window, denom allowlist).
	params := s.GetParams(ctx)
	if err := auth.ValidateWithParams(params, sdkCtx.ChainID()); err != nil {
		return nil, err
	}

	// 5. Signature verification.
	if err := s.verifySenderSignature(ctx, auth, req.Signature); err != nil {
		return nil, err
	}

	// 6. Blocked-address guard.
	toAddr := auth.GetToAddress()
	if s.bankKeeper.BlockedAddr(toAddr) {
		return nil, errorsmod.Wrapf(sdkerrors.ErrUnauthorized,
			"recipient address %s is blocked from receiving funds", auth.To)
	}

	// 7. Execute the transfer.
	if err := s.bankKeeper.SendCoins(ctx, fromAddr, toAddr, auth.Coins); err != nil {
		return nil, errorsmod.Wrap(err, "bank.SendCoins failed")
	}

	// 8. Commit nonce consumption.
	record := s.NewNonceRecord(ctx, auth)
	s.SetNonceRecord(ctx, fromAddr, nonce, record)

	// 9. Emit event.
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

// ── ReceiveWithAuthorization ──────────────────────────────────────────────────

// ReceiveWithAuthorization is the pull variant: the *recipient* submits the tx.
// The MsgServer enforces tx.signer == authorization.To before all other checks,
// preventing front-running by third parties.
//
// Validation order mirrors TransferWithAuthorization with one extra step at top:
//  0. Enforce receiver == authorization.To.
//     1–9. Identical to TransferWithAuthorization.
func (s msgServer) ReceiveWithAuthorization(
	ctx context.Context,
	req *types.MsgReceiveWithAuthorization,
) (*types.MsgReceiveWithAuthorizationResponse, error) {
	if req == nil {
		return nil, errorsmod.Wrap(sdkerrors.ErrInvalidRequest, "nil request")
	}

	sdkCtx := sdk.UnwrapSDKContext(ctx)

	// 0 + 1. Stateless validation including receiver == to check.
	if err := req.ValidateBasic(); err != nil {
		return nil, err
	}
	auth := req.Authorization

	// 2. Time bounds.
	if !auth.IsActive(sdkCtx.BlockTime()) {
		return nil, auth.TimeBoundsError(sdkCtx.BlockTime())
	}

	// 3. Replay gate.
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

	// 4. Param validation.
	params := s.GetParams(ctx)
	if err := auth.ValidateWithParams(params, sdkCtx.ChainID()); err != nil {
		return nil, err
	}

	// 5. Signature.
	if err := s.verifySenderSignature(ctx, auth, req.Signature); err != nil {
		return nil, err
	}

	// 6. Blocked address — recipient is the tx signer so this check is less
	//    likely to fire, but module accounts could still be caught here.
	toAddr := auth.GetToAddress()
	if s.bankKeeper.BlockedAddr(toAddr) {
		return nil, errorsmod.Wrapf(sdkerrors.ErrUnauthorized,
			"recipient address %s is blocked", auth.To)
	}

	// 7. Transfer.
	if err := s.bankKeeper.SendCoins(ctx, fromAddr, toAddr, auth.Coins); err != nil {
		return nil, errorsmod.Wrap(err, "bank.SendCoins failed")
	}

	// 8. Record.
	record := s.NewNonceRecord(ctx, auth)
	s.SetNonceRecord(ctx, fromAddr, nonce, record)

	// 9. Event.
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

// ── CancelAuthorization ───────────────────────────────────────────────────────

// CancelAuthorization lets a sender mark a nonce as consumed without executing
// a transfer. Any facilitator holding the corresponding signed Authorization
// will be unable to submit it after this call.
//
// The sender must be the tx signer — their account sequence is incremented once,
// which is the expected cost of revocation.
//
// Design: CancelAuthorization intentionally does NOT require the full
// Authorization struct — only the nonce is needed. This prevents a race
// condition where a facilitator could front-run a cancel by submitting the
// authorization in the same block.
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

	// If the nonce was already consumed (by a transfer or prior cancel), this
	// is a no-op from a security standpoint. We return ErrCancelNonceNotFound
	// so clients can distinguish "cancel succeeded" from "nonce was already used".
	// Note: HasNonce checks for any consumption, not just cancellations.
	if s.HasNonce(ctx, senderAddr, nonce) {
		return nil, errorsmod.Wrapf(types.ErrNonceAlreadyUsed,
			"nonce %s is already consumed for sender %s — nothing to cancel",
			nonce.String(), req.Sender)
	}

	// Build a cancel record. Since we don't have the original Authorization,
	// we use the max valid window to compute a conservative prune_after.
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

// ── UpdateParams ──────────────────────────────────────────────────────────────

// UpdateParams is governance-gated. Only the governance module account
// (stored as k.authority) may submit this message.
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

// ── Internal helpers ──────────────────────────────────────────────────────────

// verifySenderSignature retrieves the sender's public key from x/auth and
// verifies the signature over AuthorizationSignBytes(auth).
//
// Fails if:
//   - the sender account does not exist
//   - the account has no public key registered (has never sent a tx)
//   - the signature does not verify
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

	// eth_secp256k1 verification (go-ethereum) rejects high-S (EIP-2). Normalize
	// compact R||S so clients are not required to low-S encode off-chain.
	sigForVerify := append([]byte(nil), sig...)
	if len(sigForVerify) == 65 {
		sigForVerify = sigForVerify[:64]
	}
	sigForVerify = ethsecp256k1.NormalizeCompactSignature(sigForVerify)

	if !pubKey.VerifySignature(digest, sigForVerify) {
		return errorsmod.Wrapf(types.ErrInvalidSignature,
			"signature verification failed for sender %s (nonce %s)",
			auth.From, hex.EncodeToString(auth.Nonce))
	}

	return nil
}
