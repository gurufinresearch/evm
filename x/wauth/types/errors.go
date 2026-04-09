package types

import errorsmod "cosmossdk.io/errors"

// Module sentinel errors.
// Error codes 2–99 are reserved for this module; code 1 is ErrTxDecode (SDK).
var (
	// ErrInvalidNonce is returned when a nonce is the wrong length, zero, or
	// cannot be decoded from hex.
	ErrInvalidNonce = errorsmod.Register(ModuleName, 2, "invalid nonce")

	// ErrNonceAlreadyUsed is returned when the (sender, nonce) pair already
	// exists in the module's KVStore, indicating a replay attempt.
	ErrNonceAlreadyUsed = errorsmod.Register(ModuleName, 3, "nonce already used")

	// ErrAuthorizationExpired is returned when block_time >= valid_before.
	ErrAuthorizationExpired = errorsmod.Register(ModuleName, 4, "authorization expired")

	// ErrAuthorizationNotYetValid is returned when block_time < valid_after.
	ErrAuthorizationNotYetValid = errorsmod.Register(ModuleName, 5, "authorization not yet valid")

	// ErrInvalidValidWindow is returned when valid_after >= valid_before, or
	// when valid_before - valid_after exceeds Params.MaxValidWindowSeconds.
	ErrInvalidValidWindow = errorsmod.Register(ModuleName, 6, "invalid valid window")

	// ErrInvalidSignature is returned when the sender's signature over the
	// Authorization payload does not verify against their account public key.
	ErrInvalidSignature = errorsmod.Register(ModuleName, 7, "invalid signature")

	// ErrReceiverMismatch is returned by MsgReceiveWithAuthorization when the
	// tx signer does not match authorization.To.
	ErrReceiverMismatch = errorsmod.Register(ModuleName, 8, "receiver does not match authorization.to")

	// ErrChainIDMismatch is returned when the authorization's chain_id does not
	// match the chain's current chain ID, preventing cross-chain replay.
	ErrChainIDMismatch = errorsmod.Register(ModuleName, 9, "authorization chain_id mismatch")

	// ErrDenomNotAllowed is returned when Params.EnabledDenoms is non-empty and
	// the authorization contains a coin whose denom is not in the allowlist.
	ErrDenomNotAllowed = errorsmod.Register(ModuleName, 10, "denom not allowed by module params")

	// ErrInvalidAuthorization is a catch-all for malformed Authorization fields
	// (empty coins, zero amounts, identical from/to addresses, etc.).
	ErrInvalidAuthorization = errorsmod.Register(ModuleName, 11, "invalid authorization")

	// ErrCancelNonceNotFound is returned by MsgCancelAuthorization when the
	// specified nonce has not been consumed and was never recorded. This is not
	// an error in the security sense — it just means the nonce is already
	// unspent and nothing needs to be done. Clients should treat it as a no-op.
	ErrCancelNonceNotFound = errorsmod.Register(ModuleName, 12, "nonce not found; nothing to cancel")
)
