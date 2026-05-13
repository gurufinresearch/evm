package types

import (
	"context"

	sdk "github.com/cosmos/cosmos-sdk/types"
	authtypes "github.com/cosmos/cosmos-sdk/x/auth/types"
)

// AccountKeeper is the x/auth surface wauth needs.
type AccountKeeper interface {
	GetAccount(ctx context.Context, addr sdk.AccAddress) sdk.AccountI
	HasAccount(ctx context.Context, addr sdk.AccAddress) bool
	GetModuleAddress(moduleName string) sdk.AccAddress
}

// BankKeeper is the x/bank surface wauth needs.
type BankKeeper interface {
	SendCoins(ctx context.Context, fromAddr, toAddr sdk.AccAddress, amt sdk.Coins) error
	BlockedAddr(toAddr sdk.AccAddress) bool
	SpendableCoins(ctx context.Context, addr sdk.AccAddress) sdk.Coins
}

// AuthorityResolver resolves module account addresses (gov authority).
type AuthorityResolver interface {
	GetModuleAddress(moduleName string) sdk.AccAddress
}

// AuthKeeper extends AccountKeeper for pubkey lookup on the sender account.
type AuthKeeper interface {
	AccountKeeper
}

var _ sdk.AccountI = (*authtypes.BaseAccount)(nil)
