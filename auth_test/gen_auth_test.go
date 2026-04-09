package transauth_test

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
	"time"

	gogoproto "github.com/cosmos/gogoproto/proto"
	"github.com/stretchr/testify/require"

	"github.com/cosmos/cosmos-sdk/crypto/keyring"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	secp256k1ecdsa "github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"github.com/ethereum/go-ethereum/crypto"

	sdk "github.com/cosmos/cosmos-sdk/types"
	"github.com/cosmos/evm/config"
	"github.com/cosmos/evm/crypto/ethsecp256k1"
	"github.com/cosmos/evm/crypto/hd"
	"github.com/cosmos/evm/x/wauth/types"
)

// authorizationFile is the JSON schema consumed by:
//
//	evmd tx wauth transfer-with-authorization --auth-file auth.json
type authorizationFile struct {
	From        string `json:"from"`
	To          string `json:"to"`
	Coins       string `json:"coins"`
	Nonce       string `json:"nonce"`
	ValidAfter  string `json:"valid_after,omitempty"`
	ValidBefore string `json:"valid_before"`
	ChainID     string `json:"chain_id"`
	Memo        string `json:"memo,omitempty"`
	Signature   string `json:"signature"`
}

// TestGenerateAuthorizationJSON generates signed authorization files for manual CLI testing.
// Run with: go test -v -run TestGenerateAuthorizationJSON -write-files
//
// Written files can be used immediately:
//
//	evmd tx wauth transfer-with-authorization \
//	  --auth-file testdata/auth_normal.json \
//	  --from relayer --chain-id evmos_9001-2
var writeFiles = false

func init() {
	for _, arg := range os.Args {
		if arg == "-write-files" || arg == "--write-files" {
			writeFiles = true
		}
	}
}

// newTestKey derives the same key as `evmd keys add`: eth_secp256k1 on hd.BIP44HDPath
// (see github.com/cosmos/evm/crypto/hd EthSecp256k1.Derive and evmd root keyring options).
// Only for tests — never use in production.
func newTestKey(t *testing.T, mnemonic string) *ethsecp256k1.PrivKey {
	t.Helper()

	derived, err := hd.EthSecp256k1.Derive()(mnemonic, keyring.DefaultBIP39Passphrase, hd.BIP44HDPath)
	require.NoError(t, err)

	return &ethsecp256k1.PrivKey{Key: derived}
}

// pubKeyToBech32 derives the account bech32 address from an eth_secp256k1 public key
// (Keccak/Ethereum-style 20-byte address, matching github.com/cosmos/evm/crypto/ethsecp256k1).
func pubKeyToBech32(pub *ethsecp256k1.PubKey) string {
	return sdk.AccAddress(pub.Address()).String()
}

// buildAuthFile is the core helper: builds an Authorization, computes the
// signing digest using the same logic as types.AuthorizationSignBytes,
// signs it, and returns the populated authorizationFile struct.
func buildAuthFile(
	t *testing.T,
	ethPriv *ethsecp256k1.PrivKey,
	fromAddr, toAddr, coinsStr, chainID, memo string,
	windowDur time.Duration,
) authorizationFile {
	t.Helper()

	// Parse coins.
	coins, err := sdk.ParseCoinsNormalized(coinsStr)
	require.NoError(t, err)
	require.False(t, coins.IsZero(), "coins must be non-zero")

	// Parse addresses.
	from, err := sdk.AccAddressFromBech32(fromAddr)
	require.NoError(t, err)
	to, err := sdk.AccAddressFromBech32(toAddr)
	require.NoError(t, err)

	// Generate random nonce.
	nonceBz := make([]byte, types.NonceSize)
	_, err = rand.Read(nonceBz)
	require.NoError(t, err)
	nonce, err := types.NonceFromBytes(nonceBz)
	require.NoError(t, err)

	// Time window. valid_after left unset (zero) so the same payload can be
	// submitted with `evmd tx wauth transfer ...` without --valid-after.
	now := time.Now().UTC()
	var validAfter time.Time
	// RFC3339 in JSON / CLI has no sub-second field by default; parsing the
	// string zeroes nanoseconds. Truncate before signing so the digest matches
	// what decodeAuthorization rebuilds from flags or auth-file.
	validBefore := now.Add(windowDur).Truncate(time.Second)
	if !validAfter.IsZero() {
		validAfter = validAfter.Truncate(time.Second)
	}

	// Build Authorization using the module's constructor.
	auth := types.NewAuthorization(from, to, coins, nonce, validAfter, validBefore, chainID, memo)

	// Compute signing digest.
	// Must exactly match types.AuthorizationSignBytes:
	//   1. Zero the Memo field
	//   2. gogoproto.Marshal
	//   3. sha256
	signingPayload := auth
	signingPayload.Memo = ""
	payloadBz, err := gogoproto.Marshal(&signingPayload)
	require.NoError(t, err)
	digestArr := sha256.Sum256(payloadBz)

	// eth_secp256k1.VerifySignature hashes the 32-byte digest with Keccak256
	// before ECDSA (see crypto/ethsecp256k1). Sign the same hash the chain verifies.
	signHash := crypto.Keccak256Hash(digestArr[:]).Bytes()
	decredPriv := secp256k1.PrivKeyFromBytes(ethPriv.Key)
	sigRaw := secp256k1ecdsa.SignCompact(decredPriv, signHash, false)
	require.Len(t, sigRaw, 65, "SignCompact must return 65 bytes")
	sig := sigRaw[1:] // drop recovery byte → 64-byte R||S
	require.Len(t, sig, 64)
	sig = ethsecp256k1.NormalizeCompactSignature(sig)

	require.True(t, ethPriv.PubKey().VerifySignature(digestArr[:], sig),
		"self-verification failed: eth_secp256k1 rejected signature")

	ok, err := types.VerifyAuthorizationSignature(auth, sig, ethPriv.PubKey())
	require.NoError(t, err)
	require.True(t, ok, "types.VerifyAuthorizationSignature rejected the generated signature")

	af := authorizationFile{
		From:        fromAddr,
		To:          toAddr,
		Coins:       coins.String(),
		Nonce:       nonce.String(),
		ValidBefore: validBefore.Format(time.RFC3339),
		ChainID:     chainID,
		Memo:        memo,
		Signature:   hex.EncodeToString(sig),
	}
	if !validAfter.IsZero() {
		af.ValidAfter = validAfter.Format(time.RFC3339)
	}
	return af
}

// ── Tests ─────────────────────────────────────────────────────────────────────

func TestGenerateAuthorizationJSON(t *testing.T) {
	// Deterministic test keys derived from seeds.
	// Export real keys for integration testing:
	//   evmd keys export alice --unarmored-hex --unsafe
	aliceKey := newTestKey(t, "will wear settle write dance topic tape sea glory hotel oppose rebel client problem era video gossip glide during yard balance cancel file rose")
	bobKey := newTestKey(t, "hazard romance certain flash maze black drill cinnamon stereo horn student nice pitch cloud soul version game left future tilt cat coral family talk")

	aliceAddr := pubKeyToBech32(aliceKey.PubKey().(*ethsecp256k1.PubKey))
	bobAddr := pubKeyToBech32(bobKey.PubKey().(*ethsecp256k1.PubKey))

	t.Logf("Alice address: %s", aliceAddr)
	t.Logf("Bob   address: %s", bobAddr)
	t.Logf("Alice privkey: %x (TEST ONLY)", aliceKey.Key)

	cases := []struct {
		name      string
		from      string
		fromKey   *ethsecp256k1.PrivKey
		to        string
		coins     string
		chainID   string
		memo      string
		window    time.Duration
		outFile   string
		wantError bool
	}{
		{
			name:    "normal transfer — 5 min window",
			from:    aliceAddr,
			fromKey: aliceKey,
			to:      bobAddr,
			coins:   "1000000atest",
			chainID: "9001",
			memo:    "",
			window:  5 * time.Minute,
			outFile: "testdata/auth_normal.json",
		},
		// {
		// 	name:    "with memo — memo excluded from digest",
		// 	from:    aliceAddr,
		// 	fromKey: aliceKey,
		// 	to:      bobAddr,
		// 	coins:   "500000uetest",
		// 	chainID: "9001",
		// 	memo:    "payment for invoice #42",
		// 	window:  10 * time.Minute,
		// 	outFile: "testdata/auth_with_memo.json",
		// },
		// {
		// 	name:    "multi-denom coins",
		// 	from:    aliceAddr,
		// 	fromKey: aliceKey,
		// 	to:      bobAddr,
		// 	coins:   "1000000uetest,500utest",
		// 	chainID: "9001",
		// 	window:  3 * time.Minute,
		// 	outFile: "testdata/auth_multidenom.json",
		// },
		// {
		// 	name:    "tight 30s window — simulates x402 payment",
		// 	from:    aliceAddr,
		// 	fromKey: aliceKey,
		// 	to:      bobAddr,
		// 	coins:   "100uetest",
		// 	chainID: "9001",
		// 	window:  30 * time.Second,
		// 	outFile: "testdata/auth_tight_window.json",
		// },
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			af := buildAuthFile(t,
				tc.fromKey,
				tc.from, tc.to,
				tc.coins, tc.chainID, tc.memo,
				tc.window,
			)

			bz, err := json.MarshalIndent(af, "", "  ")
			require.NoError(t, err)

			t.Logf("Authorization JSON:\n%s", bz)
			t.Logf("CLI command:\n  evmd tx wauth transfer-with-authorization --auth-file %s --from relayer --chain-id %s", tc.outFile, tc.chainID)

			if writeFiles {
				require.NoError(t, os.MkdirAll("testdata", 0o755))
				require.NoError(t, os.WriteFile(tc.outFile, bz, 0o644))
				t.Logf("Written: %s", tc.outFile)
			}
		})
	}
}

// TestMemoExcludedFromDigest proves that two authorizations differing only in
// Memo produce identical signing digests — the facilitator can annotate freely.
func TestMemoExcludedFromDigest(t *testing.T) {
	aliceKey := newTestKey(t, "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about")
	bobKey := newTestKey(t, "legal winner thank year wave sausage worth useful legal winner thank yellow")
	aliceAddr := pubKeyToBech32(aliceKey.PubKey().(*ethsecp256k1.PubKey))
	bobAddr := pubKeyToBech32(bobKey.PubKey().(*ethsecp256k1.PubKey))

	coins, _ := sdk.ParseCoinsNormalized("1000000uetest")
	from, _ := sdk.AccAddressFromBech32(aliceAddr)
	to, _ := sdk.AccAddressFromBech32(bobAddr)

	nonceBz := make([]byte, types.NonceSize)
	_, _ = rand.Read(nonceBz)
	nonce, _ := types.NonceFromBytes(nonceBz)

	now := time.Now().UTC()
	validAfter := now.Add(-5 * time.Second)
	validBefore := now.Add(5 * time.Minute)

	authNoMemo := types.NewAuthorization(from, to, coins, nonce, validAfter, validBefore, "9001", "")
	authWithMemo := types.NewAuthorization(from, to, coins, nonce, validAfter, validBefore, "9001", "invoice #99")

	digestNoMemo, err := types.AuthorizationSignBytes(authNoMemo)
	require.NoError(t, err)

	digestWithMemo, err := types.AuthorizationSignBytes(authWithMemo)
	require.NoError(t, err)

	require.Equal(t, digestNoMemo, digestWithMemo,
		"Memo must not affect the signing digest")
}

// TestNonceUniquePerGeneration checks that two calls produce different nonces.
func TestNonceUniquePerGeneration(t *testing.T) {
	n1, err := types.GenerateNonce()
	require.NoError(t, err)

	n2, err := types.GenerateNonce()
	require.NoError(t, err)

	require.NotEqual(t, n1, n2, "two generated nonces must differ")
	require.False(t, n1.IsZero())
	require.False(t, n2.IsZero())
}

// TestSignatureRoundTrip generates a sig and verifies it matches via both
// the raw secp256k1 path and the module's VerifyAuthorizationSignature helper.

// func TestSignatureRoundTrip(t *testing.T) {
// 	aliceKey := newTestKey(t, "alice-roundtrip-seed")
// 	bobKey := newTestKey(t, "bob-roundtrip-seed")

// 	coins, _ := sdk.ParseCoinsNormalized("42uetest")
// 	from, _ := sdk.AccAddressFromBech32(pubKeyToBech32(aliceKey.PubKey().(*ethsecp256k1.PubKey)))
// 	to, _ := sdk.AccAddressFromBech32(pubKeyToBech32(bobKey.PubKey().(*ethsecp256k1.PubKey)))
// 	nonce, _ := types.GenerateNonce()
// 	now := time.Now().UTC()

// 	auth := types.NewAuthorization(from, to, coins, nonce,
// 		now.Add(-time.Second), now.Add(time.Minute), "9001", "")

// 	// Compute digest the same way the module does.
// 	digest, err := types.AuthorizationSignBytes(auth)
// 	require.NoError(t, err)
// 	require.Len(t, digest, 32)

// 	// Sign.
// 	sigRaw := secp256k1ecdsa.SignCompact(secp256k1.PrivKeyFromBytes(aliceKey.Key), digest, false)
// 	sig := sigRaw[1:] // strip recovery byte

// 	// Verify via module helper (this is what MsgServer calls).
// 	sdkPub := cosmosPubKeyFromSecp256k1(aliceKey.PubKey())
// 	ok, err := types.VerifyAuthorizationSignature(auth, sig, sdkPub)
// 	require.NoError(t, err)
// 	require.True(t, ok)

// 	// Wrong key must not verify.
// 	wrongKey := newTestKey(t, "wrong-key-seed")
// 	wrongPub := cosmosPubKeyFromSecp256k1(wrongKey.PubKey())
// 	ok, err = types.VerifyAuthorizationSignature(auth, sig, wrongPub)
// 	require.NoError(t, err)
// 	require.False(t, ok, "signature must not verify against wrong public key")
// }

func init() {
	// Match evmd main: same bech32 prefixes as github.com/cosmos/evm/config.
	config.SetBech32Prefixes(sdk.GetConfig())
}
