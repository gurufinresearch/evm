package cli

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestParseQueryNonce(t *testing.T) {
	t.Parallel()
	hex64 := strings.Repeat("01", 32)

	testCases := []struct {
		name    string
		input   string
		wantErr bool
	}{
		{"64 hex chars", hex64, false},
		{"0x prefix", "0x" + hex64, false},
		{"uppercase hex", "0x" + strings.ToUpper(hex64), false},
		{"invalid hex char", "0x" + strings.Repeat("0", 63) + "g", true},
		{"wrong byte length 31", strings.Repeat("ab", 31), true},
		{"wrong byte length 33", strings.Repeat("ab", 33), true},
		{"empty", "", true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			n, err := parseQueryNonce(tc.input)
			if tc.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, hex64, n.String())
		})
	}
}

func TestCmdQueryParamsMetadata(t *testing.T) {
	cmd := CmdQueryParams()
	require.Equal(t, "params", cmd.Use)
	require.NotEmpty(t, cmd.Short)
	require.NoError(t, cmd.Args(cmd, []string{}))
}

func TestCmdQueryNonceStatusMetadata(t *testing.T) {
	cmd := CmdQueryNonceStatus()
	require.Contains(t, cmd.Use, "nonce-status")
	require.Error(t, cmd.Args(cmd, []string{}))
	require.NoError(t, cmd.Args(cmd, []string{"cosmos1abc", strings.Repeat("0", 64)}))
}

func TestCmdQueryNonceRecordsMetadata(t *testing.T) {
	cmd := CmdQueryNonceRecords()
	require.Contains(t, cmd.Use, "nonce-records")
	require.Error(t, cmd.Args(cmd, []string{}))
	require.NoError(t, cmd.Args(cmd, []string{"cosmos1abc"}))
}

func TestCmdQueryValidateAuthorizationMetadata(t *testing.T) {
	cmd := CmdQueryValidateAuthorization()
	require.Equal(t, "validate", cmd.Use)
	require.NotNil(t, cmd.Flags().Lookup(flagAuthFile))
}
