package cli

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/cosmos/cosmos-sdk/client"
	"github.com/cosmos/cosmos-sdk/client/flags"
	"github.com/cosmos/cosmos-sdk/client/tx"
	sdk "github.com/cosmos/cosmos-sdk/types"

	"github.com/cosmos/evm/x/wauth/types"
)

const (
	flagFromAddr      = "from-addr"
	flagTo            = "to"
	flagCoins         = "coins"
	flagNonce         = "nonce"
	flagValidAfter    = "valid-after"
	flagValidBefore   = "valid-before"
	flagAuthChainID   = "auth-chain-id"
	flagAuthMemo      = "auth-memo"
	flagSignature     = "signature"
	flagAuthFile      = "auth-file"
	flagBatchFile     = "batch-file"
)

// authorizationFile is the JSON shape for --auth-file.
//
//	{
//	  "from":         "cosmos1...",
//	  "to":           "cosmos1...",
//	  "coins":        "1000uatom",
//	  "nonce":        "a1b2...64hex",
//	  "valid_after":  "2024-01-01T00:00:00Z",  // optional
//	  "valid_before": "2024-01-01T01:00:00Z",
//	  "chain_id":     "cosmoshub-4",
//	  "memo":         "",                       // optional
//	  "signature":    "aabb...128hex"
//	}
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

// resolveAuthorizationInput reads --auth-file or inline flags into auth+sig.
func resolveAuthorizationInput(cmd *cobra.Command) (types.Authorization, []byte, error) {
	path, _ := cmd.Flags().GetString(flagAuthFile)
	if path != "" {
		return parseAuthFile(path)
	}

	required := []string{flagFromAddr, flagTo, flagCoins, flagNonce, flagValidBefore, flagAuthChainID, flagSignature}
	for _, f := range required {
		v, _ := cmd.Flags().GetString(f)
		if v == "" {
			return types.Authorization{}, nil, fmt.Errorf(
				"either --auth-file or all of --%s must be provided (missing --%s)",
				strings.Join(required, ", --"), f,
			)
		}
	}

	fromStr, _ := cmd.Flags().GetString(flagFromAddr)
	toStr, _ := cmd.Flags().GetString(flagTo)
	coinsStr, _ := cmd.Flags().GetString(flagCoins)
	nonceStr, _ := cmd.Flags().GetString(flagNonce)
	validAfterStr, _ := cmd.Flags().GetString(flagValidAfter)
	validBeforeStr, _ := cmd.Flags().GetString(flagValidBefore)
	chainID, _ := cmd.Flags().GetString(flagAuthChainID)
	memo, _ := cmd.Flags().GetString(flagAuthMemo)
	sigStr, _ := cmd.Flags().GetString(flagSignature)

	return buildAuthorization(fromStr, toStr, coinsStr, nonceStr,
		validAfterStr, validBeforeStr, chainID, memo, sigStr)
}

// parseAuthFile reads and parses a JSON authorization file.
func parseAuthFile(path string) (types.Authorization, []byte, error) {
	bz, err := os.ReadFile(path)
	if err != nil {
		return types.Authorization{}, nil, fmt.Errorf("reading auth file %q: %w", path, err)
	}
	var af authorizationFile
	if err := json.Unmarshal(bz, &af); err != nil {
		return types.Authorization{}, nil, fmt.Errorf("parsing auth file %q: %w", path, err)
	}
	return buildAuthorization(af.From, af.To, af.Coins, af.Nonce,
		af.ValidAfter, af.ValidBefore, af.ChainID, af.Memo, af.Signature)
}

func buildAuthorization(
	fromStr, toStr, coinsStr, nonceStr,
	validAfterStr, validBeforeStr, chainID, memo, sigStr string,
) (types.Authorization, []byte, error) {
	fromAddr, err := sdk.AccAddressFromBech32(fromStr)
	if err != nil {
		return types.Authorization{}, nil, fmt.Errorf("invalid from address %q: %w", fromStr, err)
	}
	toAddr, err := sdk.AccAddressFromBech32(toStr)
	if err != nil {
		return types.Authorization{}, nil, fmt.Errorf("invalid to address %q: %w", toStr, err)
	}

	coins, err := sdk.ParseCoinsNormalized(coinsStr)
	if err != nil {
		return types.Authorization{}, nil, fmt.Errorf("invalid coins %q: %w", coinsStr, err)
	}
	if coins.IsZero() {
		return types.Authorization{}, nil, fmt.Errorf("coins must be non-zero")
	}

	nonce, err := types.NonceFromHex(nonceStr)
	if err != nil {
		return types.Authorization{}, nil, fmt.Errorf("invalid nonce %q: %w", nonceStr, err)
	}

	var validAfter time.Time
	if validAfterStr != "" {
		validAfter, err = time.Parse(time.RFC3339, validAfterStr)
		if err != nil {
			return types.Authorization{}, nil, fmt.Errorf(
				"invalid --valid-after %q (expected RFC3339, e.g. 2024-01-01T00:00:00Z): %w",
				validAfterStr, err)
		}
	}
	if validBeforeStr == "" {
		return types.Authorization{}, nil, fmt.Errorf("--valid-before is required")
	}
	validBefore, err := time.Parse(time.RFC3339, validBeforeStr)
	if err != nil {
		return types.Authorization{}, nil, fmt.Errorf(
			"invalid --valid-before %q (expected RFC3339): %w", validBeforeStr, err)
	}

	if strings.TrimSpace(chainID) == "" {
		return types.Authorization{}, nil, fmt.Errorf("chain_id must not be empty")
	}

	sig, err := decodeHexSig(sigStr)
	if err != nil {
		return types.Authorization{}, nil, fmt.Errorf("invalid signature: %w", err)
	}

	auth := types.NewAuthorization(fromAddr, toAddr, coins, nonce,
		validAfter, validBefore, chainID, memo)

	return auth, sig, nil
}

// parseBatchAuthorizationFile reads a JSON array of authorizationFile values.
func parseBatchAuthorizationFile(path string) ([]types.SignedAuthorization, error) {
	bz, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading batch file %q: %w", path, err)
	}
	var arr []authorizationFile
	if err := json.Unmarshal(bz, &arr); err != nil {
		return nil, fmt.Errorf(
			"parsing batch file %q (expected a JSON array of authorizations): %w", path, err)
	}
	if len(arr) == 0 {
		return nil, fmt.Errorf("batch file %q: empty array", path)
	}
	out := make([]types.SignedAuthorization, 0, len(arr))
	for i, af := range arr {
		auth, sig, err := buildAuthorization(af.From, af.To, af.Coins, af.Nonce,
			af.ValidAfter, af.ValidBefore, af.ChainID, af.Memo, af.Signature)
		if err != nil {
			return nil, fmt.Errorf("batch item %d: %w", i, err)
		}
		out = append(out, types.SignedAuthorization{
			Authorization: auth,
			Signature:     sig,
		})
	}
	return out, nil
}

// decodeHexSig decodes a 64- or 65-byte secp256k1 signature from hex.
func decodeHexSig(s string) ([]byte, error) {
	if s == "" {
		return nil, fmt.Errorf("signature is empty")
	}
	bz, err := hex.DecodeString(strings.TrimPrefix(s, "0x"))
	if err != nil {
		return nil, fmt.Errorf("not valid hex: %w", err)
	}
	if len(bz) != 64 && len(bz) != 65 {
		return nil, fmt.Errorf("must be 64 or 65 bytes, got %d", len(bz))
	}
	return bz, nil
}

func addAuthorizationFlags(cmd *cobra.Command) {
	f := cmd.Flags()
	f.String(flagAuthFile, "", "Path to a JSON file containing the authorization and signature (alternative to inline flags)")
	f.String(flagFromAddr, "", "Bech32 address of the sender who signed the authorization")
	f.String(flagTo, "", "Bech32 recipient address")
	f.String(flagCoins, "", `Coins to transfer, e.g. "1000uatom,500uosmo"`)
	f.String(flagNonce, "", "Hex-encoded 32-byte nonce from the authorization (64 hex chars)")
	f.String(flagValidAfter, "", "Earliest block time (RFC3339, optional, e.g. 2024-01-01T00:00:00Z)")
	f.String(flagValidBefore, "", "Expiry block time (RFC3339, required, e.g. 2024-01-01T01:00:00Z)")
	f.String(flagAuthChainID, "", "chain_id embedded in the signed authorization payload")
	f.String(flagAuthMemo, "", "Optional memo (not part of the signed digest)")
	f.String(flagSignature, "", "Hex-encoded secp256k1 signature (64 or 65 bytes)")
}

// CmdTransferWithAuthorization returns the transfer tx command.
func CmdTransferWithAuthorization() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "transfer",
		Short: "Submit a transfer authorised by an off-chain signed payload",
		Long: `Submit MsgTransferWithAuthorization.

The facilitator (--from) pays gas. The sender authenticated by the off-chain
signature does not need to sign this transaction.

Provide the authorization via --auth-file (JSON) or the inline flags below.`,
		Args: cobra.NoArgs,
		Example: `  # Via auth file
  wauthd tx wauth transfer \
    --auth-file ./auth.json \
    --from facilitator

  # Inline flags
  wauthd tx wauth transfer \
    --from-addr cosmos1sender... \
    --to cosmos1recipient... \
    --coins 1000uatom \
    --nonce a1b2c3...64hex \
    --valid-before 2024-06-01T12:00:00Z \
    --auth-chain-id cosmoshub-4 \
    --signature aabb...128hex \
    --from facilitator`,
		RunE: func(cmd *cobra.Command, args []string) error {
			clientCtx, err := client.GetClientTxContext(cmd)
			if err != nil {
				return err
			}

			auth, sig, err := resolveAuthorizationInput(cmd)
			if err != nil {
				return err
			}

			msg := types.NewMsgTransferWithAuthorization(clientCtx.GetFromAddress(), auth, sig)
			if err := msg.ValidateBasic(); err != nil {
				return err
			}

			return tx.GenerateOrBroadcastTxCLI(clientCtx, cmd.Flags(), msg)
		},
	}

	addAuthorizationFlags(cmd)
	flags.AddTxFlagsToCmd(cmd)
	return cmd
}

// CmdMultiTransferWithAuthorization returns the multi-transfer tx command.
func CmdMultiTransferWithAuthorization() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "multi-transfer",
		Short: "Submit multiple transfers authorised by off-chain signed payloads (single tx)",
		Long: `Submit MsgMultiTransferWithAuthorization.

The facilitator (--from) pays gas once for the whole batch. Each array element
must match the JSON shape used with "transfer --auth-file" (from, to, coins,
nonce, valid_before, chain_id, signature, etc.). Each item is executed
independently; check the tx result message for success_count and per-item
results (success and error fields).`,
		Args: cobra.NoArgs,
		Example: `  # batch.json is a JSON array: [ { ... }, { ... } ]
  evmd tx wauth multi-transfer \
    --batch-file ./batch.json \
    --from facilitator`,
		RunE: func(cmd *cobra.Command, args []string) error {
			clientCtx, err := client.GetClientTxContext(cmd)
			if err != nil {
				return err
			}

			path, _ := cmd.Flags().GetString(flagBatchFile)
			if path == "" {
				return fmt.Errorf("--%s is required", flagBatchFile)
			}

			items, err := parseBatchAuthorizationFile(path)
			if err != nil {
				return err
			}

			msg := types.NewMsgMultiTransferWithAuthorization(clientCtx.GetFromAddress(), items)
			if err := msg.ValidateBasic(); err != nil {
				return err
			}

			return tx.GenerateOrBroadcastTxCLI(clientCtx, cmd.Flags(), msg)
		},
	}

	cmd.Flags().String(flagBatchFile, "", "JSON file: array of signed authorizations (same schema as transfer --auth-file, repeated)")
	_ = cmd.MarkFlagRequired(flagBatchFile)
	flags.AddTxFlagsToCmd(cmd)
	return cmd
}

// CmdReceiveWithAuthorization returns the receive (pull) tx command.
func CmdReceiveWithAuthorization() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "receive",
		Short: "Pull a transfer using a signed authorization (recipient submits tx)",
		Long: `Submit MsgReceiveWithAuthorization.

The tx signer (--from) must equal authorization.To.
This prevents third-party front-running on explicit-delivery transfers.`,
		Args: cobra.NoArgs,
		Example: `  wauthd tx wauth receive \
    --from-addr cosmos1sender... \
    --to cosmos1recipient... \
    --coins 1000uatom \
    --nonce a1b2...64hex \
    --valid-before 2024-06-01T12:00:00Z \
    --auth-chain-id cosmoshub-4 \
    --signature aabb...128hex \
    --from recipient-key`,
		RunE: func(cmd *cobra.Command, args []string) error {
			clientCtx, err := client.GetClientTxContext(cmd)
			if err != nil {
				return err
			}

			auth, sig, err := resolveAuthorizationInput(cmd)
			if err != nil {
				return err
			}

			msg := types.NewMsgReceiveWithAuthorization(clientCtx.GetFromAddress(), auth, sig)
			if err := msg.ValidateBasic(); err != nil {
				return err
			}

			return tx.GenerateOrBroadcastTxCLI(clientCtx, cmd.Flags(), msg)
		},
	}

	addAuthorizationFlags(cmd)
	flags.AddTxFlagsToCmd(cmd)
	return cmd
}

// CmdCancelAuthorization returns the cancel tx command.
func CmdCancelAuthorization() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "cancel",
		Short: "Cancel a previously signed authorization by invalidating its nonce",
		Long: `Submit MsgCancelAuthorization.

Marks the nonce as consumed without executing a transfer. Any facilitator
holding the corresponding signed payload will be unable to use it.

The --from signer must be the original authorization sender.`,
		Args: cobra.NoArgs,
		Example: `  wauthd tx wauth cancel \
    --nonce a1b2c3d4...64hexchars \
    --from sender-key`,
		RunE: func(cmd *cobra.Command, args []string) error {
			clientCtx, err := client.GetClientTxContext(cmd)
			if err != nil {
				return err
			}

			nonceStr, _ := cmd.Flags().GetString(flagNonce)
			nonce, err := types.NonceFromHex(nonceStr)
			if err != nil {
				return fmt.Errorf("invalid --nonce %q: %w", nonceStr, err)
			}

			msg := types.NewMsgCancelAuthorization(clientCtx.GetFromAddress(), nonce)
			if err := msg.ValidateBasic(); err != nil {
				return err
			}

			return tx.GenerateOrBroadcastTxCLI(clientCtx, cmd.Flags(), msg)
		},
	}

	cmd.Flags().String(flagNonce, "", "Hex-encoded 32-byte nonce to cancel (64 hex chars) [required]")
	_ = cmd.MarkFlagRequired(flagNonce)
	flags.AddTxFlagsToCmd(cmd)
	return cmd
}

// CmdUpdateParams returns the governance params-update tx command.
func CmdUpdateParams() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "update-params [params-file]",
		Short: "Update module parameters (governance authority only)",
		Long: `Submit MsgUpdateParams.

The tx signer must be the governance module authority.
All parameter fields are replaced — supply the complete desired state.

PARAMS_FILE is a path to a JSON file with the new parameters.`,
		Args: cobra.ExactArgs(1),
		Example: `  wauthd tx wauth update-params params.json \
    --from gov-authority`,
		RunE: func(cmd *cobra.Command, args []string) error {
			clientCtx, err := client.GetClientTxContext(cmd)
			if err != nil {
				return err
			}

			params, err := parseParamsFile(args[0])
			if err != nil {
				return err
			}

			msg := types.NewMsgUpdateParams(clientCtx.GetFromAddress(), params)
			if err := msg.ValidateBasic(); err != nil {
				return err
			}

			return tx.GenerateOrBroadcastTxCLI(clientCtx, cmd.Flags(), msg)
		},
	}

	flags.AddTxFlagsToCmd(cmd)
	return cmd
}

func parseParamsFile(path string) (types.Params, error) {
	bz, err := os.ReadFile(path)
	if err != nil {
		return types.Params{}, fmt.Errorf("reading params file %q: %w", path, err)
	}

	type paramsJSON struct {
		MaxValidWindowSeconds        int64    `json:"max_valid_window_seconds"`
		NoncePruneGracePeriodSeconds int64    `json:"nonce_prune_grace_period_seconds"`
		EnabledDenoms                []string `json:"enabled_denoms"`
	}
	var raw paramsJSON
	if err := json.Unmarshal(bz, &raw); err != nil {
		return types.Params{}, fmt.Errorf("parsing params file %q: %w", path, err)
	}

	p := types.NewParams(raw.MaxValidWindowSeconds, raw.NoncePruneGracePeriodSeconds, raw.EnabledDenoms)
	if err := p.Validate(); err != nil {
		return types.Params{}, fmt.Errorf("invalid params in %q: %w", path, err)
	}
	return p, nil
}
