package keeper

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/cosmos/evm/x/wauth/types"
)

func TestGetParamsDefault(t *testing.T) {
	env := newTestEnv(t)
	p := env.K.GetParams(env.Ctx)
	require.NoError(t, p.Validate())
	require.Equal(t, types.DefaultMaxValidWindowSeconds, p.MaxValidWindowSeconds)
}

func TestSetParamsRoundTrip(t *testing.T) {
	env := newTestEnv(t)
	p := types.NewParams(7200, 300, []string{"stake", "uatom"})
	require.NoError(t, env.K.SetParams(env.Ctx, p))
	got := env.K.GetParams(env.Ctx)
	require.True(t, got.Equal(p))
}

func TestSetParamsPersistsWithoutKeeperValidation(t *testing.T) {
	env := newTestEnv(t)
	bad := types.NewParams(0, 600, nil)
	require.Error(t, bad.Validate())
	require.NoError(t, env.K.SetParams(env.Ctx, bad))
	got := env.K.GetParams(env.Ctx)
	require.Equal(t, int64(0), got.MaxValidWindowSeconds)
	require.Error(t, got.Validate())
}

func TestAuthority(t *testing.T) {
	env := newTestEnv(t)
	require.Equal(t, env.Authority, env.K.Authority())
}
