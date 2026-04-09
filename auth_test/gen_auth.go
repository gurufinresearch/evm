//go:build ignore

// gen_auth.go generates a signed wauth Authorization JSON file
// that can be passed directly to:
//
//	evmd tx wauth transfer-with-authorization --auth-file auth.json --from relayer
//
// Usage:
//
//	go run gen_auth.go \
//	  -from    cosmos1abc...   \
//	  -to      cosmos1def...   \
//	  -coins   1000000atest  \
//	  -window  300            \
//	  -chain   9001   \
//	  -key     sender.key      \
//	  -out     auth.json
//
// The -key flag accepts a hex-encoded secp256k1 private key (32 bytes).
// To export Sender's key from the keyring:
//
//	evmd keys export sender --unarmored-hex --unsafe
//
// Output JSON matches the authorizationFile schema consumed by
// x/wauth/client/cli/tx.go → parseAuthFile().

package transauth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	gogoproto "github.com/cosmos/gogoproto/proto"

	sdk "github.com/cosmos/cosmos-sdk/types"
	"github.com/ethereum/go-ethereum/crypto"

	"github.com/cosmos/evm/crypto/ethsecp256k1"
	"github.com/cosmos/evm/x/wauth/types"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	ecdsa "github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
)

// authorizationFile mirrors the JSON schema in client/cli/tx.go.
// Signature and Nonce are hex-encoded strings.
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

func main() {
	fromStr := flag.String("from", "", "bech32 sender address (authorizer) [required]")
	toStr := flag.String("to", "", "bech32 recipient address [required]")
	coinsStr := flag.String("coins", "", `coins to transfer, e.g. "1000000uevmos" [required]`)
	windowSec := flag.Int64("window", 300, "validity window in seconds from now (default 5 min)")
	chainID := flag.String("chain", "", "chain_id embedded in the signed payload [required]")
	keyHex := flag.String("key", "", "hex-encoded secp256k1 private key (32 bytes) [required]")
	memo := flag.String("memo", "", "optional memo (not part of signed digest)")
	outFile := flag.String("out", "auth.json", "output JSON file path")
	flag.Parse()

	// ── Validate required flags ───────────────────────────────────────────────

	if *fromStr == "" || *toStr == "" || *coinsStr == "" || *chainID == "" || *keyHex == "" {
		fmt.Fprintln(os.Stderr, "Error: -from, -to, -coins, -chain, and -key are all required")
		flag.Usage()
		os.Exit(1)
	}

	// ── Parse addresses ───────────────────────────────────────────────────────

	fromAddr, err := sdk.AccAddressFromBech32(*fromStr)
	if err != nil {
		fatalf("invalid -from address %q: %v", *fromStr, err)
	}
	toAddr, err := sdk.AccAddressFromBech32(*toStr)
	if err != nil {
		fatalf("invalid -to address %q: %v", *toStr, err)
	}

	// ── Parse coins ───────────────────────────────────────────────────────────

	coins, err := sdk.ParseCoinsNormalized(*coinsStr)
	if err != nil {
		fatalf("invalid -coins %q: %v", *coinsStr, err)
	}
	if coins.IsZero() {
		fatalf("-coins must be non-zero")
	}

	// ── Parse private key ─────────────────────────────────────────────────────

	privKeyBz, err := hex.DecodeString(*keyHex)
	if err != nil {
		fatalf("invalid -key (not valid hex): %v", err)
	}
	if len(privKeyBz) != 32 {
		fatalf("invalid -key: must be 32 bytes, got %d", len(privKeyBz))
	}
	privKey := secp256k1.PrivKeyFromBytes(privKeyBz)

	// ── Generate nonce ────────────────────────────────────────────────────────

	nonceBz := make([]byte, types.NonceSize)
	if _, err := rand.Read(nonceBz); err != nil {
		fatalf("failed to generate random nonce: %v", err)
	}
	nonce, err := types.NonceFromBytes(nonceBz)
	if err != nil {
		fatalf("nonce construction failed: %v", err)
	}

	// ── Build time window ─────────────────────────────────────────────────────

	now := time.Now().UTC()
	var validAfter time.Time // zero = no lower bound; matches CLI without -valid-after
	validBefore := now.Add(time.Duration(*windowSec) * time.Second).Truncate(time.Second)
	if !validAfter.IsZero() {
		validAfter = validAfter.Truncate(time.Second)
	}

	// ── Build Authorization ───────────────────────────────────────────────────

	auth := types.NewAuthorization(
		fromAddr,
		toAddr,
		coins,
		nonce,
		validAfter,
		validBefore,
		*chainID,
		*memo,
	)

	// ── Compute signing digest ────────────────────────────────────────────────
	//
	// Must match AuthorizationSignBytes in x/wauth/types/signing.go:
	//   payload = auth with Memo zeroed
	//   digest  = sha256(gogoproto.Marshal(payload))

	signingPayload := auth
	signingPayload.Memo = ""

	payloadBz, err := gogoproto.Marshal(&signingPayload)
	if err != nil {
		fatalf("failed to marshal authorization for signing: %v", err)
	}
	digestArr := sha256.Sum256(payloadBz)

	// ── Sign ──────────────────────────────────────────────────────────────────
	//
	// eth_secp256k1 accounts: the chain's PubKey.VerifySignature Keccak256-hashes
	// the authorization digest before ECDSA (see crypto/ethsecp256k1). Sign that hash.
	signHash := crypto.Keccak256Hash(digestArr[:]).Bytes()

	sig := ecdsa.SignCompact(privKey, signHash, false)
	// SignCompact prepends a 1-byte recovery header — strip it to get R||S (64 bytes).
	if len(sig) == 65 {
		sig = sig[1:]
	}
	if len(sig) != 64 {
		fatalf("unexpected signature length %d (want 64)", len(sig))
	}
	sig = ethsecp256k1.NormalizeCompactSignature(sig)

	// ── Verify locally before writing ─────────────────────────────────────────

	pubKey := privKey.PubKey()
	if !pubKey.IsEqual(privKey.PubKey()) {
		fatalf("public key derivation sanity check failed")
	}

	if !verifyCompact(pubKey, signHash, sig) {
		fatalf("self-verification failed — signature does not match public key")
	}

	fmt.Printf("Self-verification: OK\n")
	fmt.Printf("Signer public key: %x\n", pubKey.SerializeCompressed())

	// ── Assemble output JSON ───────────────────────────────────────────────────

	af := authorizationFile{
		From:        fromAddr.String(),
		To:          toAddr.String(),
		Coins:       coins.String(),
		Nonce:       nonce.String(), // lowercase hex, no 0x prefix
		ValidBefore: validBefore.Format(time.RFC3339),
		ChainID:     *chainID,
		Memo:        *memo,
		Signature:   hex.EncodeToString(sig),
	}
	if !validAfter.IsZero() {
		af.ValidAfter = validAfter.Format(time.RFC3339)
	}

	bz, err := json.MarshalIndent(af, "", "  ")
	if err != nil {
		fatalf("failed to marshal output JSON: %v", err)
	}

	if err := os.WriteFile(*outFile, bz, 0o644); err != nil {
		fatalf("failed to write %s: %v", *outFile, err)
	}

	// ── Print summary ──────────────────────────────────────────────────────────

	fmt.Printf("\nAuthorization written to: %s\n", *outFile)
	fmt.Printf("  From:        %s\n", af.From)
	fmt.Printf("  To:          %s\n", af.To)
	fmt.Printf("  Coins:       %s\n", af.Coins)
	fmt.Printf("  Nonce:       %s\n", af.Nonce)
	fmt.Printf("  ValidAfter:  %s\n", af.ValidAfter)
	fmt.Printf("  ValidBefore: %s\n", af.ValidBefore)
	fmt.Printf("  ChainID:     %s\n", af.ChainID)
	fmt.Printf("  Digest:      %x\n", digestArr[:])
	fmt.Printf("  Sign hash:   %x\n", signHash)
	fmt.Printf("  Signature:   %s\n", af.Signature)
	fmt.Printf("\nSubmit with:\n")
	fmt.Printf("  evmd tx wauth transfer-with-authorization \\\n")
	fmt.Printf("    --auth-file %s \\\n", *outFile)
	fmt.Printf("    --from relayer \\\n")
	fmt.Printf("    --chain-id %s\n", *chainID)
}

// verifyCompact verifies a 64-byte compact secp256k1 signature (R||S).
// This matches the SDK's secp256k1.PubKey.VerifySignature behaviour.
func verifyCompact(pub *secp256k1.PublicKey, digest, sig []byte) bool {
	if len(sig) != 64 {
		return false
	}
	// Reconstruct DER from R||S for verification.
	var r, s secp256k1.ModNScalar
	r.SetByteSlice(sig[:32])
	s.SetByteSlice(sig[32:])
	parsedSig := ecdsa.NewSignature(&r, &s)
	return parsedSig.Verify(digest, pub)
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "Error: "+format+"\n", args...)
	os.Exit(1)
}
