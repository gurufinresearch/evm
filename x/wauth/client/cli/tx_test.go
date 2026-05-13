package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"

	"github.com/cosmos/cosmos-sdk/crypto/keys/secp256k1"
	sdk "github.com/cosmos/cosmos-sdk/types"

	"github.com/cosmos/evm/x/wauth/types"
)

func testBech32Pair(t *testing.T) (from, to string) {
	t.Helper()
	a := sdk.AccAddress(secp256k1.GenPrivKey().PubKey().Address())
	b := sdk.AccAddress(secp256k1.GenPrivKey().PubKey().Address())
	return a.String(), b.String()
}

func testNonceHex(t *testing.T) string {
	t.Helper()
	return strings.Repeat("3c", 32)
}

func testSigHex64(t *testing.T) string {
	t.Helper()
	return strings.Repeat("ab", 64)
}

func TestDecodeHexSig(t *testing.T) {
	t.Parallel()
	sig65 := strings.Repeat("cd", 64) + "ee"

	testCases := []struct {
		name    string
		input   string
		wantLen int
		wantErr bool
	}{
		{"64 bytes no 0x", strings.Repeat("ab", 64), 64, false},
		{"64 bytes with 0x", "0x" + strings.Repeat("ab", 64), 64, false},
		{"65 bytes", "0x" + sig65, 65, false},
		{"empty", "", 0, true},
		{"bad hex", "0xzz", 0, true},
		{"63 bytes", strings.Repeat("ab", 63), 0, true},
		{"66 bytes", strings.Repeat("ab", 66), 0, true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := decodeHexSig(tc.input)
			if tc.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Len(t, got, tc.wantLen)
		})
	}
}

func TestBuildAuthorization(t *testing.T) {
	from, to := testBech32Pair(t)
	nonce := testNonceHex(t)
	sig := testSigHex64(t)
	vb := "2099-06-15T12:00:00Z"

	t.Run("success minimal", func(t *testing.T) {
		auth, decSig, err := buildAuthorization(from, to, "1000stake", nonce, "", vb, "mychain-1", "", sig)
		require.NoError(t, err)
		require.Equal(t, "mychain-1", auth.ChainId)
		require.NoError(t, auth.ValidateBasic())
		require.Len(t, decSig, 64)
	})

	t.Run("success with valid_after", func(t *testing.T) {
		va := "2099-06-01T00:00:00Z"
		auth, _, err := buildAuthorization(from, to, "1stake", nonce, va, vb, "c", "memo", sig)
		require.NoError(t, err)
		require.Equal(t, "memo", auth.Memo)
	})

	t.Run("invalid from", func(t *testing.T) {
		_, _, err := buildAuthorization("not-bech32", to, "1stake", nonce, "", vb, "c", "", sig)
		require.Error(t, err)
	})

	t.Run("invalid to", func(t *testing.T) {
		_, _, err := buildAuthorization(from, "bad", "1stake", nonce, "", vb, "c", "", sig)
		require.Error(t, err)
	})

	t.Run("invalid coins", func(t *testing.T) {
		_, _, err := buildAuthorization(from, to, "@@@", nonce, "", vb, "c", "", sig)
		require.Error(t, err)
	})

	t.Run("zero coins", func(t *testing.T) {
		_, _, err := buildAuthorization(from, to, "0stake", nonce, "", vb, "c", "", sig)
		require.Error(t, err)
	})

	t.Run("invalid nonce hex", func(t *testing.T) {
		_, _, err := buildAuthorization(from, to, "1stake", "zz", "", vb, "c", "", sig)
		require.Error(t, err)
	})

	t.Run("invalid valid_after", func(t *testing.T) {
		_, _, err := buildAuthorization(from, to, "1stake", nonce, "not-rfc3339", vb, "c", "", sig)
		require.Error(t, err)
	})

	t.Run("missing valid_before", func(t *testing.T) {
		_, _, err := buildAuthorization(from, to, "1stake", nonce, "", "", "c", "", sig)
		require.Error(t, err)
	})

	t.Run("invalid valid_before", func(t *testing.T) {
		_, _, err := buildAuthorization(from, to, "1stake", nonce, "", "bad-time", "c", "", sig)
		require.Error(t, err)
	})

	t.Run("empty chain_id", func(t *testing.T) {
		_, _, err := buildAuthorization(from, to, "1stake", nonce, "", vb, "   ", "", sig)
		require.Error(t, err)
	})

	t.Run("bad signature", func(t *testing.T) {
		_, _, err := buildAuthorization(from, to, "1stake", nonce, "", vb, "c", "", "00")
		require.Error(t, err)
	})
}

func TestParseAuthFile(t *testing.T) {
	from, to := testBech32Pair(t)
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing.json")
	_, _, err := parseAuthFile(missing)
	require.Error(t, err)

	badJSON := filepath.Join(dir, "bad.json")
	require.NoError(t, os.WriteFile(badJSON, []byte("{"), 0o600))
	_, _, err = parseAuthFile(badJSON)
	require.Error(t, err)

	okPath := filepath.Join(dir, "auth.json")
	af := authorizationFile{
		From:        from,
		To:          to,
		Coins:       "500stake",
		Nonce:       testNonceHex(t),
		ValidBefore: "2099-12-31T23:59:59Z",
		ChainID:     "test-chain",
		Signature:   testSigHex64(t),
	}
	bz, err := json.Marshal(af)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(okPath, bz, 0o600))

	auth, sig, err := parseAuthFile(okPath)
	require.NoError(t, err)
	require.NoError(t, auth.ValidateBasic())
	require.Len(t, sig, 64)
}

func TestParseBatchAuthorizationFile(t *testing.T) {
	from, to := testBech32Pair(t)
	dir := t.TempDir()

	emptyPath := filepath.Join(dir, "empty.json")
	require.NoError(t, os.WriteFile(emptyPath, []byte("[]"), 0o600))
	_, err := parseBatchAuthorizationFile(emptyPath)
	require.Error(t, err)

	item := authorizationFile{
		From:        from,
		To:          to,
		Coins:       "1stake",
		Nonce:       testNonceHex(t),
		ValidBefore: "2099-01-01T00:00:00Z",
		ChainID:     "c",
		Signature:   testSigHex64(t),
	}
	badItemPath := filepath.Join(dir, "bad-item.json")
	badArr, err := json.Marshal([]authorizationFile{item, {From: "x"}})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(badItemPath, badArr, 0o600))
	_, err = parseBatchAuthorizationFile(badItemPath)
	require.Error(t, err)

	item2 := item
	item2.Nonce = strings.Repeat("4d", 32)
	item2.Signature = testSigHex64(t)
	okPath := filepath.Join(dir, "ok.json")
	arr, err := json.Marshal([]authorizationFile{item, item2})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(okPath, arr, 0o600))
	out, err := parseBatchAuthorizationFile(okPath)
	require.NoError(t, err)
	require.Len(t, out, 2)
}

func TestParseParamsFile(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing.json")
	_, err := parseParamsFile(missing)
	require.Error(t, err)

	bad := filepath.Join(dir, "bad.json")
	require.NoError(t, os.WriteFile(bad, []byte(`{"max_valid_window_seconds":0}`), 0o600))
	_, err = parseParamsFile(bad)
	require.Error(t, err)

	ok := filepath.Join(dir, "ok.json")
	raw := `{"max_valid_window_seconds":7200,"nonce_prune_grace_period_seconds":120,"enabled_denoms":["stake"]}`
	require.NoError(t, os.WriteFile(ok, []byte(raw), 0o600))
	p, err := parseParamsFile(ok)
	require.NoError(t, err)
	require.NoError(t, p.Validate())
	require.Equal(t, int64(7200), p.MaxValidWindowSeconds)
}

func TestResolveAuthorizationInput(t *testing.T) {
	from, to := testBech32Pair(t)
	dir := t.TempDir()
	authPath := filepath.Join(dir, "inline.json")
	af := authorizationFile{
		From:        from,
		To:          to,
		Coins:       "100stake",
		Nonce:       testNonceHex(t),
		ValidBefore: "2099-05-05T00:00:00Z",
		ChainID:     "chain",
		Signature:   testSigHex64(t),
	}
	bz, err := json.Marshal(af)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(authPath, bz, 0o600))

	cmd := &cobra.Command{}
	addAuthorizationFlags(cmd)
	require.NoError(t, cmd.Flags().Set(flagAuthFile, authPath))
	auth, sig, err := resolveAuthorizationInput(cmd)
	require.NoError(t, err)
	require.NoError(t, auth.ValidateBasic())
	require.Len(t, sig, 64)

	cmd2 := &cobra.Command{}
	addAuthorizationFlags(cmd2)
	_, _, err = resolveAuthorizationInput(cmd2)
	require.Error(t, err)

	cmd3 := &cobra.Command{}
	addAuthorizationFlags(cmd3)
	require.NoError(t, cmd3.Flags().Set(flagFromAddr, from))
	require.NoError(t, cmd3.Flags().Set(flagTo, to))
	require.NoError(t, cmd3.Flags().Set(flagCoins, "1stake"))
	require.NoError(t, cmd3.Flags().Set(flagNonce, testNonceHex(t)))
	require.NoError(t, cmd3.Flags().Set(flagValidBefore, "2099-07-07T00:00:00Z"))
	require.NoError(t, cmd3.Flags().Set(flagAuthChainID, "inline-chain"))
	require.NoError(t, cmd3.Flags().Set(flagSignature, testSigHex64(t)))
	auth3, _, err := resolveAuthorizationInput(cmd3)
	require.NoError(t, err)
	require.Equal(t, "inline-chain", auth3.ChainId)
}

func TestCmdTransferWithAuthorizationMetadata(t *testing.T) {
	cmd := CmdTransferWithAuthorization()
	require.Equal(t, "transfer", cmd.Use)
	require.NotNil(t, cmd.Flags().Lookup(flagAuthFile))
}

func TestCmdMultiTransferWithAuthorizationMetadata(t *testing.T) {
	cmd := CmdMultiTransferWithAuthorization()
	require.Equal(t, "multi-transfer", cmd.Use)
	require.NotNil(t, cmd.Flags().Lookup(flagBatchFile))
}

func TestCmdReceiveWithAuthorizationMetadata(t *testing.T) {
	cmd := CmdReceiveWithAuthorization()
	require.Equal(t, "receive", cmd.Use)
}

func TestCmdCancelAuthorizationMetadata(t *testing.T) {
	cmd := CmdCancelAuthorization()
	require.Equal(t, "cancel", cmd.Use)
	require.NotNil(t, cmd.Flags().Lookup(flagNonce))
}

func TestCmdUpdateParamsMetadata(t *testing.T) {
	cmd := CmdUpdateParams()
	require.Contains(t, cmd.Use, "update-params")
	require.NoError(t, cmd.Args(cmd, []string{"file.json"}))
	require.Error(t, cmd.Args(cmd, []string{}))
}

func TestNewMsgFromBuiltAuthorization(t *testing.T) {
	from, to := testBech32Pair(t)
	fac := sdk.AccAddress(secp256k1.GenPrivKey().PubKey().Address())
	auth, sig, err := buildAuthorization(from, to, "10stake", testNonceHex(t), "", "2099-08-08T00:00:00Z", "c", "", testSigHex64(t))
	require.NoError(t, err)
	msg := types.NewMsgTransferWithAuthorization(fac, auth, sig)
	require.NoError(t, msg.ValidateBasic())
}
