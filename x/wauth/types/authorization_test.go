package types

import (
	"testing"
	"time"

	"github.com/stretchr/testify/suite"

	"github.com/cosmos/cosmos-sdk/crypto/keys/secp256k1"
	sdk "github.com/cosmos/cosmos-sdk/types"
)

type AuthorizationTestSuite struct {
	suite.Suite

	addrFrom sdk.AccAddress
	addrTo   sdk.AccAddress
	nonce    Nonce
}

func TestAuthorizationTestSuite(t *testing.T) {
	suite.Run(t, new(AuthorizationTestSuite))
}

func (suite *AuthorizationTestSuite) SetupTest() {
	suite.addrFrom = sdk.AccAddress(secp256k1.GenPrivKey().PubKey().Address())
	suite.addrTo = sdk.AccAddress(secp256k1.GenPrivKey().PubKey().Address())
	nb := make([]byte, NonceSize)
	for i := range nb {
		nb[i] = 0x42
	}
	var err error
	suite.nonce, err = NonceFromBytes(nb)
	suite.Require().NoError(err)
}

func (suite *AuthorizationTestSuite) TestNewAuthorizationValidateBasic() {
	va := time.Now().UTC().Truncate(time.Second)
	vb := va.Add(time.Hour)
	coins := sdk.NewCoins(sdk.NewInt64Coin("stake", 1))

	auth := NewAuthorization(suite.addrFrom, suite.addrTo, coins, suite.nonce, va, vb, "test-chain-1", "memo")
	suite.Require().NoError(auth.ValidateBasic())

	authSame := NewAuthorization(suite.addrFrom, suite.addrFrom, coins, suite.nonce, va, vb, "test-chain-1", "")
	suite.Require().Error(authSame.ValidateBasic())

	authBadFrom := auth
	authBadFrom.From = "not-bech32"
	suite.Require().Error(authBadFrom.ValidateBasic())

	authZeroCoins := NewAuthorization(suite.addrFrom, suite.addrTo, sdk.NewCoins(), suite.nonce, va, vb, "c", "")
	suite.Require().Error(authZeroCoins.ValidateBasic())

	var zeroNonce Nonce
	authZeroN := NewAuthorization(suite.addrFrom, suite.addrTo, coins, zeroNonce, va, vb, "c", "")
	suite.Require().Error(authZeroN.ValidateBasic())

	authNoChain := NewAuthorization(suite.addrFrom, suite.addrTo, coins, suite.nonce, va, vb, "  ", "")
	suite.Require().Error(authNoChain.ValidateBasic())
}

func (suite *AuthorizationTestSuite) TestValidateWithParams() {
	va := time.Now().UTC().Truncate(time.Second)
	vb := va.Add(time.Hour)
	coins := sdk.NewCoins(sdk.NewInt64Coin("stake", 1))
	params := NewParams(3600, 600, []string{"stake"})

	auth := NewAuthorization(suite.addrFrom, suite.addrTo, coins, suite.nonce, va, vb, "chain-a", "")
	suite.Require().Error(auth.ValidateWithParams(params, "other-chain"))
	suite.Require().NoError(auth.ValidateWithParams(params, "chain-a"))

	authBadDenom := NewAuthorization(suite.addrFrom, suite.addrTo, sdk.NewCoins(sdk.NewInt64Coin("ubad", 1)), suite.nonce, va, vb, "chain-a", "")
	suite.Require().Error(authBadDenom.ValidateWithParams(params, "chain-a"))

	vbFar := va.Add(4000 * time.Second)
	authWide := NewAuthorization(suite.addrFrom, suite.addrTo, coins, suite.nonce, va, vbFar, "chain-a", "")
	suite.Require().Error(authWide.ValidateWithParams(params, "chain-a"))
}

func (suite *AuthorizationTestSuite) TestTimeBounds() {
	va := time.Now().UTC().Truncate(time.Second)
	vb := va.Add(time.Hour)
	coins := sdk.NewCoins(sdk.NewInt64Coin("stake", 1))
	auth := NewAuthorization(suite.addrFrom, suite.addrTo, coins, suite.nonce, va, vb, "c", "")

	suite.Require().False(auth.IsActive(va.Add(-time.Second)))
	suite.Require().Error(auth.TimeBoundsError(va.Add(-time.Second)))

	suite.Require().False(auth.IsActive(vb))
	suite.Require().Error(auth.TimeBoundsError(vb))

	mid := va.Add(30 * time.Minute)
	suite.Require().True(auth.IsActive(mid))
	suite.Require().NoError(auth.TimeBoundsError(mid))
}

func (suite *AuthorizationTestSuite) TestEqualAndSignBytes() {
	va := time.Now().UTC().Truncate(time.Second)
	vb := va.Add(time.Hour)
	coins := sdk.NewCoins(sdk.NewInt64Coin("stake", 1))

	a := NewAuthorization(suite.addrFrom, suite.addrTo, coins, suite.nonce, va, vb, "c", "m1")
	b := NewAuthorization(suite.addrFrom, suite.addrTo, coins, suite.nonce, va, vb, "c", "m2")
	suite.Require().False(a.Equal(b))

	d1, err := a.SignBytes()
	suite.Require().NoError(err)
	d2, err := b.SignBytes()
	suite.Require().NoError(err)
	suite.Require().Equal(d1, d2, "memo must not affect digest")
}
