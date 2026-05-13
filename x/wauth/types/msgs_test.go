package types

import (
	"testing"
	"time"

	"github.com/stretchr/testify/suite"

	"github.com/cosmos/cosmos-sdk/crypto/keys/secp256k1"
	sdk "github.com/cosmos/cosmos-sdk/types"
	authtypes "github.com/cosmos/cosmos-sdk/x/auth/types"
	govtypes "github.com/cosmos/cosmos-sdk/x/gov/types"
)

type MsgsTestSuite struct {
	suite.Suite

	facilitator sdk.AccAddress
	from        sdk.AccAddress
	to          sdk.AccAddress
	nonce       Nonce
	sig64       []byte
}

func TestMsgsTestSuite(t *testing.T) {
	suite.Run(t, new(MsgsTestSuite))
}

func (suite *MsgsTestSuite) SetupTest() {
	suite.facilitator = sdk.AccAddress(secp256k1.GenPrivKey().PubKey().Address())
	suite.from = sdk.AccAddress(secp256k1.GenPrivKey().PubKey().Address())
	suite.to = sdk.AccAddress(secp256k1.GenPrivKey().PubKey().Address())
	nb := make([]byte, NonceSize)
	nb[0] = 0x77
	var err error
	suite.nonce, err = NonceFromBytes(nb)
	suite.Require().NoError(err)
	suite.sig64 = make([]byte, 64)
}

func (suite *MsgsTestSuite) validAuthorization() Authorization {
	va := time.Now().UTC().Truncate(time.Second)
	vb := va.Add(time.Hour)
	return NewAuthorization(
		suite.from,
		suite.to,
		sdk.NewCoins(sdk.NewInt64Coin("stake", 1)),
		suite.nonce,
		va,
		vb,
		"test-chain",
		"",
	)
}

func (suite *MsgsTestSuite) TestMsgTransferWithAuthorization() {
	auth := suite.validAuthorization()
	msg := NewMsgTransferWithAuthorization(suite.facilitator, auth, suite.sig64)
	suite.Require().NoError(msg.ValidateBasic())
	suite.Require().Len(msg.GetSigners(), 1)
	suite.Require().True(msg.GetSigners()[0].Equals(suite.facilitator))

	bad := NewMsgTransferWithAuthorization(suite.facilitator, auth, []byte{1})
	suite.Require().Error(bad.ValidateBasic())

	badFac := NewMsgTransferWithAuthorization(sdk.AccAddress{}, auth, suite.sig64)
	badFac.Facilitator = "bad"
	suite.Require().Error(badFac.ValidateBasic())
}

func (suite *MsgsTestSuite) TestMsgMultiTransferWithAuthorization() {
	auth := suite.validAuthorization()
	item := SignedAuthorization{Authorization: auth, Signature: suite.sig64}
	msg := NewMsgMultiTransferWithAuthorization(suite.facilitator, []SignedAuthorization{item})
	suite.Require().NoError(msg.ValidateBasic())

	empty := NewMsgMultiTransferWithAuthorization(suite.facilitator, nil)
	suite.Require().Error(empty.ValidateBasic())

	dup := NewMsgMultiTransferWithAuthorization(suite.facilitator, []SignedAuthorization{item, item})
	suite.Require().NoError(dup.ValidateBasic())
}

func (suite *MsgsTestSuite) TestMsgMultiTransferMaxItems() {
	auth := suite.validAuthorization()
	items := make([]SignedAuthorization, DefaultMaxMultiTransferItems+1)
	for i := range items {
		nb := make([]byte, NonceSize)
		nb[0] = byte(i + 1)
		nb[1] = byte(i >> 8)
		n, err := NonceFromBytes(nb)
		suite.Require().NoError(err)
		a := auth
		a.Nonce = n.Bytes()
		items[i] = SignedAuthorization{Authorization: a, Signature: suite.sig64}
	}
	msg := NewMsgMultiTransferWithAuthorization(suite.facilitator, items)
	suite.Require().Error(msg.ValidateBasic())
}

func (suite *MsgsTestSuite) TestMsgReceiveWithAuthorization() {
	auth := suite.validAuthorization()
	msg := NewMsgReceiveWithAuthorization(suite.to, auth, suite.sig64)
	suite.Require().NoError(msg.ValidateBasic())

	bad := NewMsgReceiveWithAuthorization(suite.from, auth, suite.sig64)
	suite.Require().Error(bad.ValidateBasic())
}

func (suite *MsgsTestSuite) TestMsgCancelAuthorization() {
	msg := NewMsgCancelAuthorization(suite.from, suite.nonce)
	suite.Require().NoError(msg.ValidateBasic())
	suite.Require().Len(msg.GetSigners(), 1)

	var z Nonce
	bad := NewMsgCancelAuthorization(suite.from, z)
	suite.Require().Error(bad.ValidateBasic())
}

func (suite *MsgsTestSuite) TestMsgUpdateParams() {
	authAddr := authtypes.NewModuleAddress(govtypes.ModuleName)
	msg := NewMsgUpdateParams(authAddr, DefaultParams())
	suite.Require().NoError(msg.ValidateBasic())

	bad := NewMsgUpdateParams(sdk.AccAddress{}, DefaultParams())
	bad.Authority = "invalid"
	suite.Require().Error(bad.ValidateBasic())

	badParams := NewMsgUpdateParams(authAddr, NewParams(0, 600, nil))
	suite.Require().Error(badParams.ValidateBasic())
}

func (suite *MsgsTestSuite) TestValidateSignatureBytesEdge() {
	suite.Require().Error(validateSignatureBytes(nil))
	suite.Require().Error(validateSignatureBytes([]byte{1, 2, 3}))
	sig65 := append([]byte(nil), suite.sig64...)
	sig65 = append(sig65, 0)
	suite.Require().NoError(validateSignatureBytes(sig65))
}
