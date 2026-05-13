package types

import errorsmod "cosmossdk.io/errors"

// Registered module errors (codes 2+; 1 is SDK decode).
var (
	ErrInvalidNonce               = errorsmod.Register(ModuleName, 2, "invalid nonce")
	ErrNonceAlreadyUsed           = errorsmod.Register(ModuleName, 3, "nonce already used")
	ErrAuthorizationExpired       = errorsmod.Register(ModuleName, 4, "authorization expired")
	ErrAuthorizationNotYetValid   = errorsmod.Register(ModuleName, 5, "authorization not yet valid")
	ErrInvalidValidWindow         = errorsmod.Register(ModuleName, 6, "invalid valid window")
	ErrInvalidSignature           = errorsmod.Register(ModuleName, 7, "invalid signature")
	ErrReceiverMismatch           = errorsmod.Register(ModuleName, 8, "receiver does not match authorization.to")
	ErrChainIDMismatch            = errorsmod.Register(ModuleName, 9, "authorization chain_id mismatch")
	ErrDenomNotAllowed            = errorsmod.Register(ModuleName, 10, "denom not allowed by module params")
	ErrInvalidAuthorization       = errorsmod.Register(ModuleName, 11, "invalid authorization")
	ErrCancelNonceNotFound        = errorsmod.Register(ModuleName, 12, "nonce not found; nothing to cancel")
)
