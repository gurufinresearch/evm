package types

import (
	"time"

	errorsmod "cosmossdk.io/errors"
	sdk "github.com/cosmos/cosmos-sdk/types"
	sdkerrors "github.com/cosmos/cosmos-sdk/types/errors"
)

// Ensure all Msg types implement sdk.Msg at compile time.
var (
	_ sdk.Msg = &MsgTransferWithAuthorization{}
	_ sdk.Msg = &MsgReceiveWithAuthorization{}
	_ sdk.Msg = &MsgCancelAuthorization{}
	_ sdk.Msg = &MsgUpdateParams{}
)

// ── MsgTransferWithAuthorization ─────────────────────────────────────────────

// NewMsgTransferWithAuthorization constructs a facilitator-submitted transfer.
func NewMsgTransferWithAuthorization(
	facilitator sdk.AccAddress,
	authorization Authorization,
	signature []byte,
) *MsgTransferWithAuthorization {
	return &MsgTransferWithAuthorization{
		Facilitator:   facilitator.String(),
		Authorization: authorization,
		Signature:     signature,
	}
}

// ValidateBasic performs stateless validation:
//   - All addresses are valid bech32.
//   - Authorization fields are self-consistent (window ordering, non-empty coins).
//   - Signature is present and the right length.
//
// Stateful checks (time bounds, nonce uniqueness, sig verification, balances)
// are deferred to MsgServer.
func (m *MsgTransferWithAuthorization) ValidateBasic() error {
	if _, err := sdk.AccAddressFromBech32(m.Facilitator); err != nil {
		return errorsmod.Wrapf(sdkerrors.ErrInvalidAddress,
			"invalid facilitator address: %s", err)
	}
	if err := validateAuthorization(&m.Authorization); err != nil {
		return err
	}
	if err := validateSignatureBytes(m.Signature); err != nil {
		return err
	}
	return nil
}

// GetSigners returns the facilitator as the only required tx signer.
// The sender is authenticated via off-chain signature, not as a tx signer.
func (m *MsgTransferWithAuthorization) GetSigners() []sdk.AccAddress {
	addr, _ := sdk.AccAddressFromBech32(m.Facilitator)
	return []sdk.AccAddress{addr}
}

// ── MsgReceiveWithAuthorization ──────────────────────────────────────────────

// NewMsgReceiveWithAuthorization constructs a recipient-submitted (pull) transfer.
func NewMsgReceiveWithAuthorization(
	receiver sdk.AccAddress,
	authorization Authorization,
	signature []byte,
) *MsgReceiveWithAuthorization {
	return &MsgReceiveWithAuthorization{
		Receiver:      receiver.String(),
		Authorization: authorization,
		Signature:     signature,
	}
}

func (m *MsgReceiveWithAuthorization) ValidateBasic() error {
	receiver, err := sdk.AccAddressFromBech32(m.Receiver)
	if err != nil {
		return errorsmod.Wrapf(sdkerrors.ErrInvalidAddress,
			"invalid receiver address: %s", err)
	}
	if err := validateAuthorization(&m.Authorization); err != nil {
		return err
	}

	// Stateless receiver == to check.
	// The MsgServer repeats this check with parsed AccAddresses, but catching
	// it here gives a clearer error message before any state is touched.
	toAddr, err := sdk.AccAddressFromBech32(m.Authorization.To)
	if err != nil {
		return errorsmod.Wrapf(sdkerrors.ErrInvalidAddress,
			"invalid authorization.to address: %s", err)
	}
	if !receiver.Equals(toAddr) {
		return errorsmod.Wrapf(ErrReceiverMismatch,
			"receiver %s must equal authorization.to %s",
			m.Receiver, m.Authorization.To,
		)
	}
	if err := validateSignatureBytes(m.Signature); err != nil {
		return err
	}
	return nil
}

func (m *MsgReceiveWithAuthorization) GetSigners() []sdk.AccAddress {
	addr, _ := sdk.AccAddressFromBech32(m.Receiver)
	return []sdk.AccAddress{addr}
}

// ── MsgCancelAuthorization ───────────────────────────────────────────────────

// NewMsgCancelAuthorization constructs a sender-initiated nonce revocation.
// nonce is the typed Nonce value from the Authorization being cancelled.
func NewMsgCancelAuthorization(sender sdk.AccAddress, nonce Nonce) *MsgCancelAuthorization {
	return &MsgCancelAuthorization{
		Sender: sender.String(),
		Nonce:  nonce.Bytes(), // field is []byte after casttype removal
	}
}

func (m *MsgCancelAuthorization) ValidateBasic() error {
	if _, err := sdk.AccAddressFromBech32(m.Sender); err != nil {
		return errorsmod.Wrapf(sdkerrors.ErrInvalidAddress,
			"invalid sender address: %s", err)
	}
	// Nonce — plain []byte. Validate length and non-zero here since
	// casttype was removed; size enforcement is now application-level.
	nonce, err := NonceFromBytes(m.Nonce)
	if err != nil {
		return errorsmod.Wrap(ErrInvalidNonce, err.Error())
	}
	if nonce.IsZero() {
		return errorsmod.Wrap(ErrInvalidNonce,
			"nonce must not be zero; use the 32-byte random value from the Authorization")
	}
	return nil
}

func (m *MsgCancelAuthorization) GetSigners() []sdk.AccAddress {
	addr, _ := sdk.AccAddressFromBech32(m.Sender)
	return []sdk.AccAddress{addr}
}

// ── MsgUpdateParams ──────────────────────────────────────────────────────────

// NewMsgUpdateParams constructs a governance params update.
func NewMsgUpdateParams(authority sdk.AccAddress, params Params) *MsgUpdateParams {
	return &MsgUpdateParams{
		Authority: authority.String(),
		Params:    params,
	}
}

func (m *MsgUpdateParams) ValidateBasic() error {
	if _, err := sdk.AccAddressFromBech32(m.Authority); err != nil {
		return errorsmod.Wrapf(sdkerrors.ErrInvalidAddress,
			"invalid authority address: %s", err)
	}
	return m.Params.Validate()
}

func (m *MsgUpdateParams) GetSigners() []sdk.AccAddress {
	addr, _ := sdk.AccAddressFromBech32(m.Authority)
	return []sdk.AccAddress{addr}
}

// ── shared Authorization validator ───────────────────────────────────────────

// validateAuthorization performs all stateless checks on an Authorization.
// It is called by ValidateBasic of every Msg that embeds an Authorization.
func validateAuthorization(a *Authorization) error {
	if a == nil {
		return errorsmod.Wrap(ErrInvalidAuthorization, "authorization cannot be nil")
	}

	// Addresses.
	fromAddr, err := sdk.AccAddressFromBech32(a.From)
	if err != nil {
		return errorsmod.Wrapf(sdkerrors.ErrInvalidAddress,
			"invalid authorization.from: %s", err)
	}
	toAddr, err := sdk.AccAddressFromBech32(a.To)
	if err != nil {
		return errorsmod.Wrapf(sdkerrors.ErrInvalidAddress,
			"invalid authorization.to: %s", err)
	}
	if fromAddr.Equals(toAddr) {
		return errorsmod.Wrap(ErrInvalidAuthorization,
			"authorization.from and authorization.to must differ")
	}

	// Coins.
	if err := a.Coins.Validate(); err != nil {
		return errorsmod.Wrapf(ErrInvalidAuthorization,
			"invalid coins: %s", err)
	}
	if a.Coins.IsZero() {
		return errorsmod.Wrap(ErrInvalidAuthorization, "coins must be non-zero")
	}

	// Nonce — plain []byte after casttype removal.
	nonce, err := NonceFromBytes(a.Nonce)
	if err != nil {
		return errorsmod.Wrap(ErrInvalidNonce, err.Error())
	}
	if nonce.IsZero() {
		return errorsmod.Wrap(ErrInvalidNonce, "nonce must not be zero")
	}

	// Time window.
	if err := validateTimeWindow(a.ValidAfter, a.ValidBefore); err != nil {
		return err
	}

	// chain_id must be present (non-empty). Value is checked against chain
	// context in MsgServer, not here.
	if a.ChainId == "" {
		return errorsmod.Wrap(ErrInvalidAuthorization, "chain_id must not be empty")
	}

	return nil
}

// validateTimeWindow checks that valid_after < valid_before.
// The max window duration check requires Params and is done in MsgServer.
func validateTimeWindow(validAfter, validBefore time.Time) error {
	if validBefore.IsZero() {
		return errorsmod.Wrap(ErrInvalidValidWindow, "valid_before must be set")
	}
	if !validAfter.IsZero() && !validAfter.Before(validBefore) {
		return errorsmod.Wrapf(ErrInvalidValidWindow,
			"valid_after (%s) must be before valid_before (%s)",
			validAfter, validBefore,
		)
	}
	return nil
}

// validateSignatureBytes checks that a raw signature byte slice is present
// and the correct length for a compact secp256k1 signature (R || S, 64 bytes).
// Recovery-ID variants (65 bytes) are also accepted here; the MsgServer
// selects the right verification path.
func validateSignatureBytes(sig []byte) error {
	if len(sig) == 0 {
		return errorsmod.Wrap(sdkerrors.ErrTxDecode, "signature must not be empty")
	}
	if len(sig) != 64 && len(sig) != 65 {
		return errorsmod.Wrapf(sdkerrors.ErrTxDecode,
			"signature must be 64 or 65 bytes, got %d", len(sig))
	}
	return nil
}
