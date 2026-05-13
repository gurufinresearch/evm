package types

import (
	"github.com/cosmos/cosmos-sdk/codec"
	codectypes "github.com/cosmos/cosmos-sdk/codec/types"
	sdk "github.com/cosmos/cosmos-sdk/types"
	"github.com/cosmos/cosmos-sdk/types/msgservice"
)

// RegisterLegacyAminoCodec registers concrete Msgs on LegacyAmino.
func RegisterLegacyAminoCodec(cdc *codec.LegacyAmino) {
	cdc.RegisterConcrete(
		&MsgTransferWithAuthorization{},
		"cosmos/evm/MsgTransferWithAuthorization",
		nil,
	)
	cdc.RegisterConcrete(
		&MsgMultiTransferWithAuthorization{},
		"cosmos/evm/MsgMultiTransferWithAuthorization",
		nil,
	)
	cdc.RegisterConcrete(
		&MsgReceiveWithAuthorization{},
		"cosmos/evm/MsgReceiveWithAuthorization",
		nil,
	)
	cdc.RegisterConcrete(
		&MsgCancelAuthorization{},
		"cosmos/evm/MsgCancelAuthorization",
		nil,
	)
	cdc.RegisterConcrete(
		&MsgUpdateParams{},
		"cosmos/evm/x/wauth/MsgUpdateParams",
		nil,
	)
}

// RegisterInterfaces registers Msgs with the InterfaceRegistry.
func RegisterInterfaces(registry codectypes.InterfaceRegistry) {
	registry.RegisterImplementations(
		(*sdk.Msg)(nil),
		&MsgTransferWithAuthorization{},
		&MsgMultiTransferWithAuthorization{},
		&MsgReceiveWithAuthorization{},
		&MsgCancelAuthorization{},
		&MsgUpdateParams{},
	)

	msgservice.RegisterMsgServiceDesc(registry, &_Msg_serviceDesc)
}

var (
	amino     = codec.NewLegacyAmino()
	ModuleCdc = codec.NewProtoCodec(codectypes.NewInterfaceRegistry())
)

func init() {
	RegisterLegacyAminoCodec(amino)
	amino.Seal()
}
