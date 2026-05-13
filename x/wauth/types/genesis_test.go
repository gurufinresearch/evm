package types

import (
	"testing"
	"time"

	"github.com/stretchr/testify/suite"
)

type GenesisTestSuite struct {
	suite.Suite
}

func TestGenesisTestSuite(t *testing.T) {
	suite.Run(t, new(GenesisTestSuite))
}

func (suite *GenesisTestSuite) TestDefaultGenesisState() {
	gs := DefaultGenesisState()
	suite.Require().NoError(gs.Validate())
	suite.Require().NotNil(gs)
	suite.Require().Len(gs.NonceRecords, 0)
}

func (suite *GenesisTestSuite) TestGenesisValidate() {
	validParams := DefaultParams()
	now := time.Now().UTC().Truncate(time.Second)
	nonce := bytes32(0x11)

	rec := NonceRecord{
		From:       "cosmos1senderxxxxxxxxxxxxxxxxxxxx",
		Nonce:      nonce,
		ConsumedAt: now,
		PruneAfter: now.Add(time.Hour),
	}

	testCases := []struct {
		name     string
		genState *GenesisState
		expPass  bool
	}{
		{
			"default",
			DefaultGenesisState(),
			true,
		},
		{
			"new genesis with record",
			NewGenesisState(validParams, []NonceRecord{rec}),
			true,
		},
		{
			"invalid params",
			NewGenesisState(NewParams(0, 600, nil), nil),
			false,
		},
		{
			"empty from in record",
			NewGenesisState(validParams, []NonceRecord{{
				From:       "",
				Nonce:      nonce,
				ConsumedAt: now,
				PruneAfter: now.Add(time.Hour),
			}}),
			false,
		},
		{
			"prune before consumed",
			NewGenesisState(validParams, []NonceRecord{{
				From:       "cosmos1senderxxxxxxxxxxxxxxxxxxxx",
				Nonce:      nonce,
				ConsumedAt: now,
				PruneAfter: now.Add(-time.Hour),
			}}),
			false,
		},
		{
			"duplicate from+nonce",
			NewGenesisState(validParams, []NonceRecord{rec, rec}),
			false,
		},
	}

	for _, tc := range testCases {
		suite.Run(tc.name, func() {
			err := tc.genState.Validate()
			if tc.expPass {
				suite.Require().NoError(err)
			} else {
				suite.Require().Error(err)
			}
		})
	}
}

func (suite *GenesisTestSuite) TestNonceRecordString() {
	now := time.Date(2024, 1, 2, 3, 4, 5, 0, time.UTC)
	r := NonceRecord{
		From:       "cosmos1abc",
		Nonce:      bytes32(1),
		ConsumedAt: now,
		PruneAfter: now.Add(time.Minute),
	}
	s := r.String()
	suite.Require().Contains(s, "cosmos1abc")
	suite.Require().Contains(s, "Nonce:")
}

func bytes32(v byte) []byte {
	b := make([]byte, NonceSize)
	for i := range b {
		b[i] = v
	}
	return b
}
