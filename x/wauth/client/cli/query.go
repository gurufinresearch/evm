package cli

import (
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/cosmos/cosmos-sdk/client"
	"github.com/cosmos/cosmos-sdk/client/flags"

	"github.com/cosmos/evm/x/wauth/types"
)

// ── CmdQueryParams ────────────────────────────────────────────────────────────

// CmdQueryParams queries the current module parameters.
func CmdQueryParams() *cobra.Command {
	cmd := &cobra.Command{
		Use:     "params",
		Short:   "Query the wauth module parameters",
		Args:    cobra.NoArgs,
		Example: `  wauthd query wauth params`,
		RunE: func(cmd *cobra.Command, args []string) error {
			clientCtx, err := client.GetClientQueryContext(cmd)
			if err != nil {
				return err
			}
			res, err := types.NewQueryClient(clientCtx).Params(
				cmd.Context(), &types.QueryParamsRequest{},
			)
			if err != nil {
				return err
			}
			return clientCtx.PrintProto(res)
		},
	}

	flags.AddQueryFlagsToCmd(cmd)
	return cmd
}

// ── CmdQueryNonceStatus ───────────────────────────────────────────────────────

// CmdQueryNonceStatus checks whether a (from, nonce) pair has been consumed.
//
// Arguments:
//
//	FROM   bech32 sender address
//	NONCE  hex-encoded 32-byte nonce (64 hex chars, optionally 0x-prefixed)
func CmdQueryNonceStatus() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "nonce-status [from] [nonce]",
		Short: "Check whether a nonce has already been consumed for a sender",
		Long: `Returns used=true if the (from, nonce) pair is already spent.
Returns used=false if the nonce is available for submission.

FROM is the bech32 sender address.
NONCE is the hex-encoded 32-byte nonce (64 hex chars, optionally 0x-prefixed).`,
		Args: cobra.ExactArgs(2),
		Example: `  wauthd query wauth nonce-status \
    cosmos1abcdef... \
    a1b2c3d4e5f6...64hexchars`,
		RunE: func(cmd *cobra.Command, args []string) error {
			clientCtx, err := client.GetClientQueryContext(cmd)
			if err != nil {
				return err
			}

			from := args[0]
			nonceStr := args[1]

			// Validate client-side before the round-trip.
			if _, err := parseQueryNonce(nonceStr); err != nil {
				return fmt.Errorf("invalid nonce argument %q: %w", nonceStr, err)
			}

			res, err := types.NewQueryClient(clientCtx).NonceStatus(
				cmd.Context(), &types.QueryNonceStatusRequest{
					From:  from,
					Nonce: nonceStr,
				},
			)
			if err != nil {
				return err
			}
			return clientCtx.PrintProto(res)
		},
	}

	flags.AddQueryFlagsToCmd(cmd)
	return cmd
}

// ── CmdQueryNonceRecords ──────────────────────────────────────────────────────

// CmdQueryNonceRecords lists all consumed NonceRecords for a sender address.
func CmdQueryNonceRecords() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "nonce-records [from]",
		Short: "List all consumed nonce records for a sender address",
		Long: `List NonceRecords stored for a given sender address.

By default only active records (prune_after still in the future) are returned.
Use --include-prunable to also show records past their prune window.`,
		Args: cobra.ExactArgs(1),
		Example: `  # Active records only
  wauthd query wauth nonce-records cosmos1abcdef...

  # Include expired records
  wauthd query wauth nonce-records cosmos1abcdef... --include-prunable

  # Paginated
  wauthd query wauth nonce-records cosmos1abcdef... --limit 50`,
		RunE: func(cmd *cobra.Command, args []string) error {
			clientCtx, err := client.GetClientQueryContext(cmd)
			if err != nil {
				return err
			}

			includePrunable, _ := cmd.Flags().GetBool("include-prunable")

			pageReq, err := client.ReadPageRequest(cmd.Flags())
			if err != nil {
				return err
			}

			res, err := types.NewQueryClient(clientCtx).NonceRecords(
				cmd.Context(), &types.QueryNonceRecordsRequest{
					From:            args[0],
					IncludePrunable: includePrunable,
					Pagination:      pageReq,
				},
			)
			if err != nil {
				return err
			}
			return clientCtx.PrintProto(res)
		},
	}

	cmd.Flags().Bool("include-prunable", false, "Include records past their prune_after time")
	flags.AddQueryFlagsToCmd(cmd)
	flags.AddPaginationFlagsToCmd(cmd, "nonce-records")
	return cmd
}

// ── CmdQueryValidateAuthorization ─────────────────────────────────────────────

// CmdQueryValidateAuthorization performs a stateless + stateful dry-run of an
// Authorization without writing any state.
//
// Runs the same checks as MsgTransferWithAuthorization in order:
//  1. Stateless field validation
//  2. Time-bounds check against current block time
//  3. Nonce uniqueness
//  4. Param-dependent checks (chain ID, max window, denom allowlist)
//  5. Signature verification
//  6. Blocked-address check
//  7. Spendable balance pre-screen
//
// Returns valid=true with an estimated gas figure on success, or
// valid=false with a descriptive error string on any failure.
func CmdQueryValidateAuthorization() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "validate",
		Short: "Dry-run an authorization against current chain state (no state change)",
		Long: `Validate an Authorization without executing the transfer.

Runs all MsgTransferWithAuthorization checks plus a spendable-balance
pre-screen. Returns valid=true and an estimated gas figure if all checks pass.

Provide the authorization via --auth-file (JSON) or the inline flags.`,
		Args: cobra.NoArgs,
		Example: `  # Via auth file
  wauthd query wauth validate --auth-file ./auth.json

  # Inline flags
  wauthd query wauth validate \
    --from-addr cosmos1sender... \
    --to cosmos1recipient... \
    --coins 1000uatom \
    --nonce a1b2...64hex \
    --valid-before 2024-06-01T12:00:00Z \
    --auth-chain-id cosmoshub-4 \
    --signature aabb...128hex`,
		RunE: func(cmd *cobra.Command, args []string) error {
			clientCtx, err := client.GetClientQueryContext(cmd)
			if err != nil {
				return err
			}

			auth, sig, err := resolveAuthorizationInput(cmd)
			if err != nil {
				return err
			}

			res, err := types.NewQueryClient(clientCtx).ValidateAuthorization(
				cmd.Context(), &types.QueryValidateAuthorizationRequest{
					Authorization: auth,
					Signature:     sig,
				},
			)
			if err != nil {
				return err
			}
			return clientCtx.PrintProto(res)
		},
	}

	addAuthorizationFlags(cmd)
	flags.AddQueryFlagsToCmd(cmd)
	return cmd
}

// ── internal helper ───────────────────────────────────────────────────────────

// parseQueryNonce decodes a hex nonce string (with or without 0x prefix) for
// client-side validation before sending a query.
func parseQueryNonce(s string) (types.Nonce, error) {
	bz, err := hex.DecodeString(strings.TrimPrefix(s, "0x"))
	if err != nil {
		return types.Nonce{}, err
	}
	return types.NonceFromBytes(bz)
}
