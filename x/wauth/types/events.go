package types

// Event type names for x/wauth.
const (
	EventTypeAuthorizationUsed      = "authorization_used"
	EventTypeAuthorizationCancelled = "authorization_cancelled"
	EventTypeAuthorizationFailed    = "authorization_failed"
	EventTypeParamsUpdated          = "params_updated"
)

// Event attribute keys.
const (
	AttributeKeyFrom        = "from"
	AttributeKeyTo          = "to"
	AttributeKeyNonce       = "nonce"
	AttributeKeyCoins       = "coins"
	AttributeKeyFacilitator = "facilitator"
	AttributeKeyValidBefore = "valid_before"
	AttributeKeyError       = "error"
)
