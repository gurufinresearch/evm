package types

import (
	"bytes"
	cryptorand "crypto/rand"
	"fmt"
	"strings"
	"time"

	errorsmod "cosmossdk.io/errors"
	sdk "github.com/cosmos/cosmos-sdk/types"
	sdkerrors "github.com/cosmos/cosmos-sdk/types/errors"
)

// NewAuthorization builds an Authorization for signing (use GenerateNonce for nonce).
func NewAuthorization(
	from, to sdk.AccAddress,
	coins sdk.Coins,
	nonce Nonce,
	validAfter, validBefore time.Time,
	chainID string,
	memo string,
) Authorization {
	return Authorization{
		From:        from.String(),
		To:          to.String(),
		Coins:       coins,
		Nonce:       nonce.Bytes(),
		ValidAfter:  validAfter,
		ValidBefore: validBefore,
		ChainId:     chainID,
		Memo:        memo,
	}
}

// ValidateBasic checks addresses, coins, nonce, time window, and chain_id.
// Block time, params, nonce store, and signature are checked in the keeper.
func (a *Authorization) ValidateBasic() error {
	if a == nil {
		return errorsmod.Wrap(ErrInvalidAuthorization, "authorization cannot be nil")
	}

	// Addresses.
	fromAddr, err := sdk.AccAddressFromBech32(a.From)
	if err != nil {
		return errorsmod.Wrapf(sdkerrors.ErrInvalidAddress,
			"invalid authorization.from %q: %s", a.From, err)
	}
	toAddr, err := sdk.AccAddressFromBech32(a.To)
	if err != nil {
		return errorsmod.Wrapf(sdkerrors.ErrInvalidAddress,
			"invalid authorization.to %q: %s", a.To, err)
	}
	if fromAddr.Equals(toAddr) {
		return errorsmod.Wrapf(ErrInvalidAuthorization,
			"authorization.from and authorization.to must differ (both are %s)", a.From)
	}

	// Coins.
	if err := a.Coins.Validate(); err != nil {
		return errorsmod.Wrapf(ErrInvalidAuthorization, "invalid coins: %s", err)
	}
	if a.Coins.IsZero() {
		return errorsmod.Wrap(ErrInvalidAuthorization, "coins must be non-zero")
	}

	// Nonce.
	nonce, err := NonceFromBytes(a.Nonce)
	if err != nil {
		return errorsmod.Wrap(ErrInvalidNonce, err.Error())
	}
	if nonce.IsZero() {
		return errorsmod.Wrap(ErrInvalidNonce,
			"nonce must not be the zero value; use a cryptographically random 32-byte value")
	}

	// Time window.
	if err := a.validateTimeWindow(); err != nil {
		return err
	}

	// chain_id.
	if strings.TrimSpace(a.ChainId) == "" {
		return errorsmod.Wrap(ErrInvalidAuthorization,
			"chain_id must not be empty; set it to prevent cross-chain replay")
	}

	return nil
}

// ValidateWithParams checks chain_id, max validity window, and denom allowlist.
func (a *Authorization) ValidateWithParams(params Params, currentChainID string) error {
	if a.ChainId != currentChainID {
		return errorsmod.Wrapf(ErrChainIDMismatch,
			"authorization chain_id %q does not match chain %q",
			a.ChainId, currentChainID)
	}

	// Max window.
	if !a.ValidAfter.IsZero() {
		window := a.ValidBefore.Sub(a.ValidAfter)
		maxWindow := time.Duration(params.MaxValidWindowSeconds) * time.Second
		if window > maxWindow {
			return errorsmod.Wrapf(ErrInvalidValidWindow,
				"authorization window %s exceeds max_valid_window_seconds %ds",
				window, params.MaxValidWindowSeconds)
		}
	}

	// Denoms.
	for _, coin := range a.Coins {
		if !params.IsDenomAllowed(coin.Denom) {
			return errorsmod.Wrapf(ErrDenomNotAllowed,
				"denom %q is not in the module's enabled_denoms allowlist", coin.Denom)
		}
	}

	return nil
}

// IsExpired is true when blockTime is not strictly before valid_before.
func (a *Authorization) IsExpired(blockTime time.Time) bool {
	return !blockTime.Before(a.ValidBefore)
}

// IsNotYetValid is true when valid_after is set and blockTime is before it.
func (a *Authorization) IsNotYetValid(blockTime time.Time) bool {
	if a.ValidAfter.IsZero() {
		return false
	}
	return blockTime.Before(a.ValidAfter)
}

// IsActive is true when valid_after <= blockTime < valid_before (zero valid_after ignored).
func (a *Authorization) IsActive(blockTime time.Time) bool {
	return !a.IsExpired(blockTime) && !a.IsNotYetValid(blockTime)
}

// TimeBoundsError returns ErrAuthorizationNotYetValid or ErrAuthorizationExpired, or nil if active.
func (a *Authorization) TimeBoundsError(blockTime time.Time) error {
	if a.IsNotYetValid(blockTime) {
		return errorsmod.Wrapf(ErrAuthorizationNotYetValid,
			"authorization not valid until %s (block time %s)",
			a.ValidAfter.UTC().Format(time.RFC3339),
			blockTime.UTC().Format(time.RFC3339),
		)
	}
	if a.IsExpired(blockTime) {
		return errorsmod.Wrapf(ErrAuthorizationExpired,
			"authorization expired at %s (block time %s)",
			a.ValidBefore.UTC().Format(time.RFC3339),
			blockTime.UTC().Format(time.RFC3339),
		)
	}
	return nil
}

// Duration returns valid_before - valid_after (or vs zero time if valid_after unset).
func (a *Authorization) Duration() time.Duration {
	if a.ValidAfter.IsZero() {
		return a.ValidBefore.Sub(time.Time{})
	}
	return a.ValidBefore.Sub(a.ValidAfter)
}

// GetFromAddress returns From as AccAddress (panics if bech32 invalid; use after ValidateBasic).
func (a *Authorization) GetFromAddress() sdk.AccAddress {
	addr, err := sdk.AccAddressFromBech32(a.From)
	if err != nil {
		panic(fmt.Sprintf(
			"wauth: invalid from address %q in Authorization after ValidateBasic: %v",
			a.From, err,
		))
	}
	return addr
}

// GetToAddress returns To as AccAddress (panics if bech32 invalid).
func (a *Authorization) GetToAddress() sdk.AccAddress {
	addr, err := sdk.AccAddressFromBech32(a.To)
	if err != nil {
		panic(fmt.Sprintf(
			"wauth: invalid to address %q in Authorization after ValidateBasic: %v",
			a.To, err,
		))
	}
	return addr
}

// GetTypedNonce returns the nonce as [32]byte (distinct from proto GetNonce []byte).
func (a *Authorization) GetTypedNonce() (Nonce, error) {
	return MustNonceFromBytes(a.Nonce), nil
}

// MustGetTypedNonce is like GetTypedNonce but panics on error.
func (a *Authorization) MustGetTypedNonce() Nonce {
	n, err := NonceFromBytes(a.Nonce)
	if err != nil {
		panic(fmt.Sprintf(
			"wauth: invalid nonce in Authorization after ValidateBasic: %v", err,
		))
	}
	return n
}

// SignBytes returns the digest to sign (see AuthorizationSignBytes).
func (a *Authorization) SignBytes() ([]byte, error) {
	return AuthorizationSignBytes(*a)
}

// Equal compares all fields including Memo (not in the signed digest).
func (a Authorization) Equal(other Authorization) bool {
	if a.From != other.From {
		return false
	}
	if a.To != other.To {
		return false
	}
	if !a.Coins.Equal(other.Coins) {
		return false
	}
	if !bytes.Equal(a.Nonce, other.Nonce) {
		return false
	}
	if !a.ValidAfter.Equal(other.ValidAfter) {
		return false
	}
	if !a.ValidBefore.Equal(other.ValidBefore) {
		return false
	}
	if a.ChainId != other.ChainId {
		return false
	}
	if a.Memo != other.Memo {
		return false
	}
	return true
}

// String implements fmt.Stringer / proto Stringer (gogoproto_stringer=false).
func (a Authorization) String() string {
	return fmt.Sprintf(
		"Authorization{From:%s To:%s Coins:%s Nonce:%x ValidAfter:%s ValidBefore:%s ChainId:%s Memo:%s}",
		a.From, a.To, a.Coins, a.Nonce,
		a.ValidAfter.UTC().Format(time.RFC3339),
		a.ValidBefore.UTC().Format(time.RFC3339),
		a.ChainId, a.Memo,
	)
}

// Describe returns a multiline summary (use for logs/CLI; String is one line).
func (a *Authorization) Describe() string {
	var b strings.Builder
	b.WriteString("Authorization{\n")
	fmt.Fprintf(&b, "  From:        %s\n", a.From)
	fmt.Fprintf(&b, "  To:          %s\n", a.To)
	fmt.Fprintf(&b, "  Coins:       %s\n", a.Coins)
	fmt.Fprintf(&b, "  Nonce:       %x\n", a.Nonce)
	if a.ValidAfter.IsZero() {
		b.WriteString("  ValidAfter:  (none)\n")
	} else {
		fmt.Fprintf(&b, "  ValidAfter:  %s\n", a.ValidAfter.UTC().Format(time.RFC3339))
	}
	fmt.Fprintf(&b, "  ValidBefore: %s\n", a.ValidBefore.UTC().Format(time.RFC3339))
	fmt.Fprintf(&b, "  ChainId:     %s\n", a.ChainId)
	if a.Memo != "" {
		fmt.Fprintf(&b, "  Memo:        %s\n", a.Memo)
	}
	b.WriteString("}")
	return b.String()
}

// GenerateNonce returns a random 32-byte nonce (use a CSPRNG, not counters).
func GenerateNonce() (Nonce, error) {
	b := make([]byte, NonceSize)
	if _, err := cryptoRandRead(b); err != nil {
		return Nonce{}, fmt.Errorf("wauth: failed to generate random nonce: %w", err)
	}
	return MustNonceFromBytes(b), nil
}

// cryptoRandRead is injectable for tests (defaults to crypto/rand.Read).
var cryptoRandRead = func(b []byte) (int, error) {
	return cryptorand.Read(b)
}

// validateTimeWindow checks valid_before and ordering vs valid_after (max window is in ValidateWithParams).
func (a *Authorization) validateTimeWindow() error {
	if a.ValidBefore.IsZero() {
		return errorsmod.Wrap(ErrInvalidValidWindow, "valid_before must be set")
	}
	if !a.ValidAfter.IsZero() && !a.ValidAfter.Before(a.ValidBefore) {
		return errorsmod.Wrapf(ErrInvalidValidWindow,
			"valid_after (%s) must be strictly before valid_before (%s)",
			a.ValidAfter.UTC().Format(time.RFC3339),
			a.ValidBefore.UTC().Format(time.RFC3339),
		)
	}
	return nil
}
