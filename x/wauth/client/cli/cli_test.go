package cli

import (
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"

	"github.com/cosmos/evm/x/wauth/types"
)

func TestGetTxCmd(t *testing.T) {
	cmd := GetTxCmd()
	require.Equal(t, types.ModuleName, cmd.Use)
	require.NotEmpty(t, cmd.Short)

	names := collectUseNames(cmd.Commands())
	require.Contains(t, names, "transfer")
	require.Contains(t, names, "multi-transfer")
	require.Contains(t, names, "receive")
	require.Contains(t, names, "cancel")
	require.Contains(t, names, "update-params")
}

func TestGetQueryCmd(t *testing.T) {
	cmd := GetQueryCmd()
	require.Equal(t, types.ModuleName, cmd.Use)

	names := collectUseNames(cmd.Commands())
	require.Contains(t, names, "params")
	require.Contains(t, names, "nonce-status")
	require.Contains(t, names, "nonce-records")
	require.Contains(t, names, "validate")
}

func collectUseNames(cmds []*cobra.Command) []string {
	out := make([]string, 0, len(cmds))
	for _, c := range cmds {
		fields := strings.Fields(c.Use)
		if len(fields) > 0 {
			out = append(out, fields[0])
		}
	}
	return out
}
