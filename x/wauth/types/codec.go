package types

import (
	"github.com/cosmos/cosmos-sdk/codec"
	codectypes "github.com/cosmos/cosmos-sdk/codec/types"
	sdk "github.com/cosmos/cosmos-sdk/types"
	"github.com/cosmos/cosmos-sdk/types/msgservice"
)

// RegisterLegacyAminoCodec registers all wauth Msg types on the
// provided LegacyAmino codec. Required for Ledger signing and amino-JSON
// transaction encoding used by older clients.
func RegisterLegacyAminoCodec(cdc *codec.LegacyAmino) {
	cdc.RegisterConcrete(
		&MsgTransferWithAuthorization{},
		"cosmos/evm/MsgTransferWithAuthorization",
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

// RegisterInterfaces registers the wauth Msg types and their
// implementations with the InterfaceRegistry. This enables protobuf Any
// encoding used by SIGN_MODE_DIRECT and gRPC.
func RegisterInterfaces(registry codectypes.InterfaceRegistry) {
	registry.RegisterImplementations(
		(*sdk.Msg)(nil),
		&MsgTransferWithAuthorization{},
		&MsgReceiveWithAuthorization{},
		&MsgCancelAuthorization{},
		&MsgUpdateParams{},
	)

	// RegisterMsgServiceDesc wires up the Msg service descriptor so that the
	// cosmos.msg.v1.signer annotation is respected by the tx validation
	// pipeline (SDK v0.50+).
	msgservice.RegisterMsgServiceDesc(registry, &_Msg_serviceDesc)
}

// module-level codec instances, mirroring the pattern used by x/bank, x/staking, etc.
var (
	// amino is the legacy amino codec, used only for Ledger and old clients.
	amino = codec.NewLegacyAmino()

	// ModuleCdc is the protobuf codec used throughout the module.
	// Prefer using codec.ProtoMarshalJSON for human-readable output.
	ModuleCdc = codec.NewProtoCodec(codectypes.NewInterfaceRegistry())
)

func init() {
	RegisterLegacyAminoCodec(amino)
	amino.Seal()
}
