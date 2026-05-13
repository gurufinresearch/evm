package keeper

import (
	"context"
	"sync"
	"testing"
	"time"

	storetypes "cosmossdk.io/store/types"
	"github.com/stretchr/testify/require"

	"github.com/cosmos/cosmos-sdk/crypto/keys/secp256k1"
	"github.com/cosmos/cosmos-sdk/runtime"
	"github.com/cosmos/cosmos-sdk/testutil"
	sdk "github.com/cosmos/cosmos-sdk/types"
	moduletestutil "github.com/cosmos/cosmos-sdk/types/module/testutil"
	authtypes "github.com/cosmos/cosmos-sdk/x/auth/types"
	govtypes "github.com/cosmos/cosmos-sdk/x/gov/types"

	"github.com/ethereum/go-ethereum/accounts"

	"github.com/cosmos/evm/crypto/ethsecp256k1"
	"github.com/cosmos/evm/x/wauth/types"
)

const testChainID = "wauth-keeper-test"

type mockAccountKeeper struct {
	mu       sync.Mutex
	accounts map[string]sdk.AccountI
}

func newMockAccountKeeper() *mockAccountKeeper {
	return &mockAccountKeeper{accounts: make(map[string]sdk.AccountI)}
}

func (m *mockAccountKeeper) SetAccount(addr sdk.AccAddress, acc sdk.AccountI) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.accounts[addr.String()] = acc
}

func (m *mockAccountKeeper) GetAccount(_ context.Context, addr sdk.AccAddress) sdk.AccountI {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.accounts[addr.String()]
}

func (m *mockAccountKeeper) HasAccount(_ context.Context, addr sdk.AccAddress) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.accounts[addr.String()]
	return ok
}

func (m *mockAccountKeeper) GetModuleAddress(moduleName string) sdk.AccAddress {
	return authtypes.NewModuleAddress(moduleName)
}

type mockBankKeeper struct {
	mu sync.Mutex

	SendCoinsFn func(ctx context.Context, fromAddr, toAddr sdk.AccAddress, amt sdk.Coins) error
	BlockedFn   func(toAddr sdk.AccAddress) bool
	SpendableFn func(ctx context.Context, addr sdk.AccAddress) sdk.Coins

	sendCalls int
	sendErr   error

	blocked  map[string]bool
	balances map[string]sdk.Coins
}

func newMockBankKeeper() *mockBankKeeper {
	return &mockBankKeeper{
		blocked:  make(map[string]bool),
		balances: make(map[string]sdk.Coins),
	}
}

func (m *mockBankKeeper) SetBalance(addr sdk.AccAddress, coins sdk.Coins) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.balances[addr.String()] = coins
}

func (m *mockBankKeeper) SetBlocked(addr sdk.AccAddress, blocked bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if blocked {
		m.blocked[addr.String()] = true
	} else {
		delete(m.blocked, addr.String())
	}
}

func (m *mockBankKeeper) SendCoins(ctx context.Context, fromAddr, toAddr sdk.AccAddress, amt sdk.Coins) error {
	m.mu.Lock()
	m.sendCalls++
	err := m.sendErr
	fn := m.SendCoinsFn
	m.mu.Unlock()
	if fn != nil {
		return fn(ctx, fromAddr, toAddr, amt)
	}
	return err
}

func (m *mockBankKeeper) BlockedAddr(toAddr sdk.AccAddress) bool {
	m.mu.Lock()
	fn := m.BlockedFn
	blocked := m.blocked[toAddr.String()]
	m.mu.Unlock()
	if fn != nil {
		return fn(toAddr)
	}
	return blocked
}

func (m *mockBankKeeper) SpendableCoins(ctx context.Context, addr sdk.AccAddress) sdk.Coins {
	m.mu.Lock()
	fn := m.SpendableFn
	coins := m.balances[addr.String()]
	m.mu.Unlock()
	if fn != nil {
		return fn(ctx, addr)
	}
	if coins.IsZero() {
		return nil
	}
	return coins
}

func (m *mockBankKeeper) SendCalls() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.sendCalls
}

func (m *mockBankKeeper) ResetSendCalls() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sendCalls = 0
}

type testEnv struct {
	T *testing.T

	Ctx sdk.Context
	K   Keeper

	Acc  *mockAccountKeeper
	Bank *mockBankKeeper

	SenderPriv *ethsecp256k1.PrivKey
	// CosmosPriv is set by newCosmosTestEnv for query paths that use pubKey.VerifySignature(digest, sig).
	CosmosPriv *secp256k1.PrivKey
	Sender     sdk.AccAddress
	Receiver   sdk.AccAddress
	Facilit    sdk.AccAddress
	Authority  string
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	key := storetypes.NewKVStoreKey(types.StoreKey)
	tKey := storetypes.NewTransientStoreKey("wauth_keeper_transient")
	ctx := testutil.DefaultContext(key, tKey)
	ctx = ctx.WithChainID(testChainID).WithBlockTime(time.Date(2026, 2, 1, 12, 0, 0, 0, time.UTC))

	encCfg := moduletestutil.MakeTestEncodingConfig()
	authority := authtypes.NewModuleAddress(govtypes.ModuleName).String()

	acc := newMockAccountKeeper()
	bank := newMockBankKeeper()

	k := NewKeeper(encCfg.Codec, runtime.NewKVStoreService(key), acc, bank, authority)

	senderPriv, err := ethsecp256k1.GenerateKey()
	require.NoError(t, err)
	senderPub := senderPriv.PubKey().(*ethsecp256k1.PubKey)
	senderAddr := sdk.AccAddress(senderPub.Address())

	baseAcc := authtypes.NewBaseAccount(senderAddr, senderPub, 0, 0)
	acc.SetAccount(senderAddr, baseAcc)

	receiver := sdk.AccAddress(secp256k1.GenPrivKey().PubKey().Address())
	facilit := sdk.AccAddress(secp256k1.GenPrivKey().PubKey().Address())

	require.NoError(t, k.SetParams(ctx, types.DefaultParams()))
	bank.SetBalance(senderAddr, sdk.NewCoins(sdk.NewInt64Coin("stake", 1_000_000)))

	return &testEnv{
		T:          t,
		Ctx:        ctx,
		K:          k,
		Acc:        acc,
		Bank:       bank,
		SenderPriv: senderPriv,
		Sender:     senderAddr,
		Receiver:   receiver,
		Facilit:    facilit,
		Authority:  authority,
	}
}

func newCosmosTestEnv(t *testing.T) *testEnv {
	t.Helper()
	key := storetypes.NewKVStoreKey(types.StoreKey)
	tKey := storetypes.NewTransientStoreKey("wauth_keeper_cosmos_transient")
	ctx := testutil.DefaultContext(key, tKey)
	ctx = ctx.WithChainID(testChainID).WithBlockTime(time.Date(2026, 2, 1, 12, 0, 0, 0, time.UTC))

	encCfg := moduletestutil.MakeTestEncodingConfig()
	authority := authtypes.NewModuleAddress(govtypes.ModuleName).String()

	acc := newMockAccountKeeper()
	bank := newMockBankKeeper()

	k := NewKeeper(encCfg.Codec, runtime.NewKVStoreService(key), acc, bank, authority)

	cosmosPriv := secp256k1.GenPrivKey()
	pub := cosmosPriv.PubKey()
	sender := sdk.AccAddress(pub.Address())
	baseAcc := authtypes.NewBaseAccount(sender, pub, 0, 0)
	acc.SetAccount(sender, baseAcc)

	receiver := sdk.AccAddress(secp256k1.GenPrivKey().PubKey().Address())
	facilit := sdk.AccAddress(secp256k1.GenPrivKey().PubKey().Address())

	require.NoError(t, k.SetParams(ctx, types.DefaultParams()))
	bank.SetBalance(sender, sdk.NewCoins(sdk.NewInt64Coin("stake", 1_000_000)))

	return &testEnv{
		T:          t,
		Ctx:        ctx,
		K:          k,
		Acc:        acc,
		Bank:       bank,
		CosmosPriv: cosmosPriv,
		Sender:     sender,
		Receiver:   receiver,
		Facilit:    facilit,
		Authority:  authority,
	}
}

func (e *testEnv) CtxGo() context.Context {
	return e.Ctx
}

func signAuthorization(t *testing.T, priv *ethsecp256k1.PrivKey, auth types.Authorization) []byte {
	t.Helper()
	digest, err := types.AuthorizationSignBytes(auth)
	require.NoError(t, err)
	// Match MetaMask personal_sign / keeper VerifyPersonalSign path (TextHash over digest).
	h := accounts.TextHash(digest)
	sig, err := priv.Sign(h)
	require.NoError(t, err)
	return sig
}

// signCosmosAuthorization signs the authorization digest for pubKey.VerifySignature(digest, sig)
// (SDK secp256k1: SHA-256 over digest inside Sign/Verify).
func signCosmosAuthorization(t *testing.T, priv *secp256k1.PrivKey, auth types.Authorization) []byte {
	t.Helper()
	digest, err := types.AuthorizationSignBytes(auth)
	require.NoError(t, err)
	sig, err := priv.Sign(digest)
	require.NoError(t, err)
	return sig
}

func (e *testEnv) validAuthWindow() (time.Time, time.Time) {
	bt := e.Ctx.BlockTime()
	// Keep window <= default max_valid_window_seconds (1h).
	return bt.Add(-30 * time.Minute), bt.Add(30 * time.Minute)
}

func (e *testEnv) newAuthorization(coins sdk.Coins, nonce types.Nonce) types.Authorization {
	va, vb := e.validAuthWindow()
	return types.NewAuthorization(e.Sender, e.Receiver, coins, nonce, va, vb, testChainID, "")
}

func (e *testEnv) randomNonce(t *testing.T) types.Nonce {
	t.Helper()
	n, err := types.GenerateNonce()
	require.NoError(t, err)
	return n
}
