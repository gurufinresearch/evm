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

// NewAuthorization constructs a fully-populated Authorization ready for
// off-chain signing. The caller must supply a cryptographically random nonce
// (use GenerateNonce) and the current chain ID.
//
// Example:
//
//	nonce, _ := types.GenerateNonce()
//	auth := types.NewAuthorization(from, to, coins, nonce, time.Now(), time.Now().Add(time.Hour), chainID, "")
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

// ── Stateless validation ──────────────────────────────────────────────────────

// ValidateBasic performs all stateless validation on the Authorization.
//
// Checks performed:
//   - from and to are valid bech32 addresses and are not equal
//   - coins are valid, sorted, and non-zero
//   - nonce is exactly 32 bytes and non-zero
//   - valid_before is set and strictly after valid_after (when valid_after is set)
//   - chain_id is non-empty
//
// Stateful checks (time bounds against block time, nonce uniqueness, max window
// duration from Params, signature verification) are deferred to MsgServer.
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

// ValidateWithParams performs the stateful, parameter-dependent validation that
// cannot be done in ValidateBasic because it requires the module's current Params.
//
// Call this in MsgServer after retrieving Params from the keeper, strictly
// before the time-bounds and nonce checks.
//
//   - Verifies valid_before - valid_after <= Params.MaxValidWindowSeconds.
//   - Verifies each coin denom is in Params.EnabledDenoms (if the allowlist is set).
//   - Verifies a.ChainId matches the chain's actual chain ID.
func (a *Authorization) ValidateWithParams(params Params, currentChainID string) error {
	// Chain ID match — prevents cross-chain replay even if the same private key
	// is used across a testnet and a mainnet fork.
	if a.ChainId != currentChainID {
		return errorsmod.Wrapf(ErrChainIDMismatch,
			"authorization chain_id %q does not match chain %q",
			a.ChainId, currentChainID)
	}

	// Max window duration.
	if !a.ValidAfter.IsZero() {
		window := a.ValidBefore.Sub(a.ValidAfter)
		maxWindow := time.Duration(params.MaxValidWindowSeconds) * time.Second
		if window > maxWindow {
			return errorsmod.Wrapf(ErrInvalidValidWindow,
				"authorization window %s exceeds max_valid_window_seconds %ds",
				window, params.MaxValidWindowSeconds)
		}
	}

	// Denom allowlist.
	for _, coin := range a.Coins {
		if !params.IsDenomAllowed(coin.Denom) {
			return errorsmod.Wrapf(ErrDenomNotAllowed,
				"denom %q is not in the module's enabled_denoms allowlist", coin.Denom)
		}
	}

	return nil
}

// ── Time-bound helpers ────────────────────────────────────────────────────────

// IsExpired returns true when blockTime is at or after valid_before.
// An expired authorization must be rejected by MsgServer regardless of
// whether the nonce has been consumed.
func (a *Authorization) IsExpired(blockTime time.Time) bool {
	return !blockTime.Before(a.ValidBefore)
}

// IsNotYetValid returns true when blockTime is before valid_after.
// A not-yet-valid authorization must be rejected even if all other checks pass.
// Returns false when valid_after is zero (open-ended lower bound).
func (a *Authorization) IsNotYetValid(blockTime time.Time) bool {
	if a.ValidAfter.IsZero() {
		return false
	}
	return blockTime.Before(a.ValidAfter)
}

// IsActive returns true when blockTime falls strictly within the authorization's
// validity window: valid_after <= blockTime < valid_before.
//
// This is the single predicate MsgServer should call for the time-bounds gate.
// When it returns false, use TimeBoundsError to get the correctly typed sentinel:
//
//	if !auth.IsActive(ctx.BlockTime()) {
//	    return nil, auth.TimeBoundsError(ctx.BlockTime())
//	}
func (a *Authorization) IsActive(blockTime time.Time) bool {
	return !a.IsExpired(blockTime) && !a.IsNotYetValid(blockTime)
}

// TimeBoundsError returns the appropriate sentinel error for the given block
// time. Returns nil when the authorization is active.
//
// Call this only after IsActive returns false — it produces the correctly
// typed ErrAuthorizationNotYetValid or ErrAuthorizationExpired with a
// human-readable description of the exact timestamps involved.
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

// Duration returns the length of the validity window (valid_before - valid_after).
// Returns valid_before - zero when valid_after is zero (open-ended lower bound),
// which is only meaningful as a relative measure.
func (a *Authorization) Duration() time.Duration {
	if a.ValidAfter.IsZero() {
		return a.ValidBefore.Sub(time.Time{})
	}
	return a.ValidBefore.Sub(a.ValidAfter)
}

// ── Typed address getters ─────────────────────────────────────────────────────

// GetFromAddress returns the sender as an sdk.AccAddress.
// Panics if the stored string is not valid bech32. This should never happen
// after ValidateBasic has passed — treat a panic here as a programmer error.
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

// GetToAddress returns the recipient as an sdk.AccAddress.
// Panics if the stored string is not valid bech32.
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

// ── Typed nonce getter ────────────────────────────────────────────────────────

// GetTypedNonce converts the proto bytes field into the strongly-typed Nonce.
// Returns an error if the stored bytes are not exactly NonceSize.
//
// The proto-generated getter is named GetNonce() and returns []byte.
// This method provides the typed variant without shadowing the generated one.
func (a *Authorization) GetTypedNonce() (Nonce, error) {
	return MustNonceFromBytes(a.Nonce), nil
}

// MustGetTypedNonce is like GetTypedNonce but panics on error.
// Use only after ValidateBasic has passed.
func (a *Authorization) MustGetTypedNonce() Nonce {
	n, err := NonceFromBytes(a.Nonce)
	if err != nil {
		panic(fmt.Sprintf(
			"wauth: invalid nonce in Authorization after ValidateBasic: %v", err,
		))
	}
	return n
}

// ── Signing ───────────────────────────────────────────────────────────────────

// SignBytes returns sha256(proto_encode(a)) — the exact digest the sender must
// sign to produce a valid authorization signature.
//
// Method wrapper around the package-level AuthorizationSignBytes:
//
//	digest, err := auth.SignBytes()
//	sig, err := privKey.Sign(digest)
func (a *Authorization) SignBytes() ([]byte, error) {
	return AuthorizationSignBytes(*a)
}

// ── Equality ──────────────────────────────────────────────────────────────────

// Equal returns true when a and other are identical in every field.
//
// Memo is included in the comparison even though it is not part of the signed
// digest — two Authorization values with different memos are different structs
// even if their security properties are identical.
//
// Coin comparison uses sdk.Coins.IsEqual which requires both sets to be sorted
// and normalised. ValidateBasic calls Coins.Validate() which enforces this, so
// Equal is safe to call on any Authorization that has passed ValidateBasic.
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

// ── proto.Message String() — required by goproto_stringer = false ────────────

// String satisfies the proto.Message interface (ProtoMessage/Reset/String).
// goproto_stringer = false in the proto file suppresses the generated version
// so that this hand-written one is used instead.
//
// Format matches the gogoproto CompactTextString style used by other SDK types.
// For human-readable CLI output use Describe() instead.
func (a Authorization) String() string {
	return fmt.Sprintf(
		"Authorization{From:%s To:%s Coins:%s Nonce:%x ValidAfter:%s ValidBefore:%s ChainId:%s Memo:%s}",
		a.From, a.To, a.Coins, a.Nonce,
		a.ValidAfter.UTC().Format(time.RFC3339),
		a.ValidBefore.UTC().Format(time.RFC3339),
		a.ChainId, a.Memo,
	)
}

// ── Human-readable output ─────────────────────────────────────────────────────

// Describe returns a multiline human-readable summary of the Authorization.
// Named Describe rather than String to avoid shadowing the proto-generated
// String() method on *Authorization.
//
// Use in CLI output and log lines:
//
//	logger.Info("processing authorization", "auth", auth.Describe())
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

// ── Nonce generation ──────────────────────────────────────────────────────────

// GenerateNonce generates a cryptographically random 32-byte Nonce suitable
// for use in a new Authorization.
//
// Always use this (or an equivalent CSPRNG) — never use a counter, timestamp,
// or any predictable value as a nonce.
func GenerateNonce() (Nonce, error) {
	b := make([]byte, NonceSize)
	if _, err := cryptoRandRead(b); err != nil {
		return Nonce{}, fmt.Errorf("wauth: failed to generate random nonce: %w", err)
	}
	return MustNonceFromBytes(b), nil
}

// cryptoRandRead is a package-level var pointing to crypto/rand.Read so that
// tests can substitute a deterministic reader for reproducible nonces.
var cryptoRandRead = func(b []byte) (int, error) {
	return cryptorand.Read(b)
}

// ── Internal ──────────────────────────────────────────────────────────────────

// validateTimeWindow checks that valid_before is set and is strictly after
// valid_after (when valid_after is non-zero). The max-window check against
// Params.MaxValidWindowSeconds is done in ValidateWithParams.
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
