package types

import (
	"testing"

	"github.com/stretchr/testify/suite"
)

type ParamsTestSuite struct {
	suite.Suite
}

func TestParamsTestSuite(t *testing.T) {
	suite.Run(t, new(ParamsTestSuite))
}

func (suite *ParamsTestSuite) TestDefaultParams() {
	p := DefaultParams()
	suite.Require().NoError(p.Validate())
	suite.Require().True(p.IsDenomAllowed("anything"))
}

func (suite *ParamsTestSuite) TestParamsValidate() {
	maxWindow := int64(86400 * 30)
	testCases := []struct {
		name     string
		params   Params
		expError bool
	}{
		{"default", DefaultParams(), false},
		{"valid custom", NewParams(7200, 120, []string{"stake"}), false},
		{"zero max window", NewParams(0, 600, nil), true},
		{"negative max window", NewParams(-1, 600, nil), true},
		{"max window over cap", NewParams(maxWindow+1, 600, nil), true},
		{"negative grace", NewParams(3600, -1, nil), true},
		{"zero grace ok", NewParams(3600, 0, nil), false},
		{"duplicate denoms", NewParams(3600, 600, []string{"stake", "stake"}), true},
		{"empty denom invalid", NewParams(3600, 600, []string{""}), true},
	}

	for _, tc := range testCases {
		suite.Run(tc.name, func() {
			err := tc.params.Validate()
			if tc.expError {
				suite.Require().Error(err)
			} else {
				suite.Require().NoError(err)
			}
		})
	}
}

func (suite *ParamsTestSuite) TestIsDenomAllowed() {
	p := NewParams(3600, 600, []string{"uatom", "uosmo"})
	suite.Require().True(p.IsDenomAllowed("uatom"))
	suite.Require().False(p.IsDenomAllowed("ubad"))
}

func (suite *ParamsTestSuite) TestParamsEqual() {
	a := DefaultParams()
	b := NewParams(DefaultMaxValidWindowSeconds, DefaultNoncePruneGracePeriodSeconds, []string{})
	suite.Require().True(a.Equal(b))
	suite.Require().False(a.Equal(NewParams(1, 600, nil)))
}

func (suite *ParamsTestSuite) TestValidateMaxValidWindowSecondsPriv() {
	suite.Require().Error(validateMaxValidWindowSeconds(0))
	suite.Require().Error(validateMaxValidWindowSeconds(86400*30 + 1))
	suite.Require().NoError(validateMaxValidWindowSeconds(1))
}

func (suite *ParamsTestSuite) TestValidateNoncePruneGracePeriodSecondsPriv() {
	suite.Require().Error(validateNoncePruneGracePeriodSeconds(-1))
	suite.Require().NoError(validateNoncePruneGracePeriodSeconds(0))
}
