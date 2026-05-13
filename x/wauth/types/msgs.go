package types

import (
	"time"

	errorsmod "cosmossdk.io/errors"
	sdk "github.com/cosmos/cosmos-sdk/types"
	sdkerrors "github.com/cosmos/cosmos-sdk/types/errors"
)

// DefaultMaxMultiTransferItems limits batch size until params add a field.
const DefaultMaxMultiTransferItems = 100

var (
	_ sdk.Msg = &MsgTransferWithAuthorization{}
	_ sdk.Msg = &MsgMultiTransferWithAuthorization{}
	_ sdk.Msg = &MsgReceiveWithAuthorization{}
	_ sdk.Msg = &MsgCancelAuthorization{}
	_ sdk.Msg = &MsgUpdateParams{}
)

// NewMsgTransferWithAuthorization builds MsgTransferWithAuthorization.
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

// ValidateBasic checks facilitator, authorization, and signature length.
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

// GetSigners returns the facilitator (sender signs off-chain).
func (m *MsgTransferWithAuthorization) GetSigners() []sdk.AccAddress {
	addr, _ := sdk.AccAddressFromBech32(m.Facilitator)
	return []sdk.AccAddress{addr}
}

// NewMsgMultiTransferWithAuthorization builds MsgMultiTransferWithAuthorization.
func NewMsgMultiTransferWithAuthorization(
	facilitator sdk.AccAddress,
	items []SignedAuthorization,
) *MsgMultiTransferWithAuthorization {
	return &MsgMultiTransferWithAuthorization{
		Facilitator: facilitator.String(),
		Items:       items,
	}
}

// ValidateBasic checks facilitator, item count cap, and each auth/sig.
func (m *MsgMultiTransferWithAuthorization) ValidateBasic() error {
	if _, err := sdk.AccAddressFromBech32(m.Facilitator); err != nil {
		return errorsmod.Wrapf(sdkerrors.ErrInvalidAddress,
			"invalid facilitator address: %s", err)
	}
	if len(m.Items) == 0 {
		return errorsmod.Wrap(sdkerrors.ErrInvalidRequest, "items must be non-empty")
	}
	if len(m.Items) > DefaultMaxMultiTransferItems {
		return errorsmod.Wrapf(sdkerrors.ErrInvalidRequest,
			"at most %d items per message, got %d",
			DefaultMaxMultiTransferItems, len(m.Items))
	}

	for i, item := range m.Items {
		if err := validateAuthorization(&item.Authorization); err != nil {
			return errorsmod.Wrapf(err, "item %d", i)
		}
		if err := validateSignatureBytes(item.Signature); err != nil {
			return errorsmod.Wrapf(err, "item %d", i)
		}
	}
	return nil
}

// GetSigners returns the facilitator.
func (m *MsgMultiTransferWithAuthorization) GetSigners() []sdk.AccAddress {
	addr, _ := sdk.AccAddressFromBech32(m.Facilitator)
	return []sdk.AccAddress{addr}
}

// NewMsgReceiveWithAuthorization builds MsgReceiveWithAuthorization.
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

	// Receiver must match authorization.to (keeper checks again).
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

// NewMsgCancelAuthorization builds MsgCancelAuthorization for the given nonce.
func NewMsgCancelAuthorization(sender sdk.AccAddress, nonce Nonce) *MsgCancelAuthorization {
	return &MsgCancelAuthorization{
		Sender: sender.String(),
		Nonce:  nonce.Bytes(),
	}
}

func (m *MsgCancelAuthorization) ValidateBasic() error {
	if _, err := sdk.AccAddressFromBech32(m.Sender); err != nil {
		return errorsmod.Wrapf(sdkerrors.ErrInvalidAddress,
			"invalid sender address: %s", err)
	}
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

// NewMsgUpdateParams builds MsgUpdateParams.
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

// validateAuthorization is shared ValidateBasic logic for Msgs carrying an Authorization.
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

	if a.ChainId == "" {
		return errorsmod.Wrap(ErrInvalidAuthorization, "chain_id must not be empty")
	}

	return nil
}

// validateTimeWindow checks valid_after < valid_before (max window in keeper).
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

// validateSignatureBytes requires 64- or 65-byte secp256k1 compact signatures.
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
