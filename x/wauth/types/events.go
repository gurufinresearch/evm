package types

// Event type constants emitted by the wauth module.
// Consumers (indexers, wallets, IBC relayers) should key on these strings.
const (
	// EventTypeAuthorizationUsed is emitted when a transfer is successfully
	// executed via MsgTransferWithAuthorization or MsgReceiveWithAuthorization.
	EventTypeAuthorizationUsed = "authorization_used"

	// EventTypeAuthorizationCancelled is emitted when a sender cancels a nonce
	// via MsgCancelAuthorization before it is submitted by a facilitator.
	EventTypeAuthorizationCancelled = "authorization_cancelled"

	// EventTypeParamsUpdated is emitted when governance updates module params.
	EventTypeParamsUpdated = "params_updated"
)

// Event attribute key constants.
const (
	// AttributeKeyFrom is the bech32 sender address in the Authorization.
	AttributeKeyFrom = "from"

	// AttributeKeyTo is the bech32 recipient address in the Authorization.
	AttributeKeyTo = "to"

	// AttributeKeyNonce is the hex-encoded 32-byte nonce that was consumed.
	AttributeKeyNonce = "nonce"

	// AttributeKeyCoins is the SDK coins string (e.g. "1000uatom,500uosmo").
	AttributeKeyCoins = "coins"

	// AttributeKeyFacilitator is the bech32 address that submitted the Msg
	// and paid gas. Omitted for MsgReceiveWithAuthorization (facilitator == to).
	AttributeKeyFacilitator = "facilitator"

	// AttributeKeyValidBefore is the RFC3339 expiry of the used authorization.
	// Useful for indexers that want to correlate with off-chain signed payloads.
	AttributeKeyValidBefore = "valid_before"
)
