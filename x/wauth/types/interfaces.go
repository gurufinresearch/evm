package types

import (
	"context"

	sdk "github.com/cosmos/cosmos-sdk/types"
	authtypes "github.com/cosmos/cosmos-sdk/x/auth/types"
)

// AccountKeeper defines the subset of x/auth keeper methods required by
// x/wauth. Using an interface (not a concrete type) keeps the module
// loosely coupled and testable with mocks.
type AccountKeeper interface {
	// GetAccount returns the account object for a given address, or nil.
	GetAccount(ctx context.Context, addr sdk.AccAddress) sdk.AccountI

	// HasAccount returns true if an account exists for the address.
	HasAccount(ctx context.Context, addr sdk.AccAddress) bool

	// GetModuleAddress returns the address of a named module account.
	// Used to resolve the governance authority address.
	GetModuleAddress(moduleName string) sdk.AccAddress
}

// BankKeeper defines the subset of x/bank keeper methods required by
// x/wauth. Only SendCoins is needed — the module never mints or burns.
type BankKeeper interface {
	// SendCoins transfers coins from fromAddr to toAddr.
	// Returns an error if fromAddr has insufficient funds or if either
	// address is blocked (e.g. a module account marked as non-transferable).
	SendCoins(ctx context.Context, fromAddr, toAddr sdk.AccAddress, amt sdk.Coins) error

	// BlockedAddr returns true if toAddr is a blocked address (e.g. a module
	// account that should not receive funds from user-initiated transfers).
	// MsgServer must check this before calling SendCoins.
	BlockedAddr(toAddr sdk.AccAddress) bool

	// SpendableCoins returns the spendable balance for an address.
	// Used by ValidateAuthorization query to pre-screen insufficient-balance.
	SpendableCoins(ctx context.Context, addr sdk.AccAddress) sdk.Coins
}

// AuthorityResolver is a small helper interface that lets the module look up
// the governance module account address at runtime. In practice this is
// satisfied by the AccountKeeper, but keeping it separate makes the dependency
// explicit and mockable.
type AuthorityResolver interface {
	GetModuleAddress(moduleName string) sdk.AccAddress
}

// AuthKeeper is used internally when signature verification requires access to
// the sender's public key via the full BaseAccount. In production this is
// satisfied by auth.Keeper.
//
// GetAccount is inherited from the embedded AccountKeeper — the public key
// is accessed by type-asserting the returned sdk.AccountI to
// cryptotypes.PubKey via account.GetPubKey().
type AuthKeeper interface {
	AccountKeeper
}

// compile-time assertion: authtypes.AccountI satisfies sdk.AccountI.
// This is already guaranteed by the SDK but makes the dependency explicit.
var _ sdk.AccountI = (*authtypes.BaseAccount)(nil)
