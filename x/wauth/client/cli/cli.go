package cli

import (
	"github.com/spf13/cobra"

	"github.com/cosmos/cosmos-sdk/client"

	"github.com/cosmos/evm/x/wauth/types"
)

// GetTxCmd returns the root transaction command for the wauth module.
func GetTxCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:                        types.ModuleName,
		Short:                      "wauth transaction sub-commands",
		DisableFlagParsing:         true,
		SuggestionsMinimumDistance: 2,
		RunE:                       client.ValidateCmd,
	}

	cmd.AddCommand(
		CmdTransferWithAuthorization(),
		CmdMultiTransferWithAuthorization(),
		CmdReceiveWithAuthorization(),
		CmdCancelAuthorization(),
		CmdUpdateParams(),
	)

	return cmd
}

// GetQueryCmd returns the root query command for the wauth module.
func GetQueryCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:                        types.ModuleName,
		Short:                      "querying commands for the wauth module",
		DisableFlagParsing:         true,
		SuggestionsMinimumDistance: 2,
		RunE:                       client.ValidateCmd,
	}

	cmd.AddCommand(
		CmdQueryParams(),
		CmdQueryNonceStatus(),
		CmdQueryNonceRecords(),
		CmdQueryValidateAuthorization(),
	)

	return cmd
}
