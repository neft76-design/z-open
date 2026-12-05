//go:build windows

package wfp

import (
	"encoding/binary"
	"net"

	"golang.org/x/sys/windows"
)

const (
	RPC_C_AUTHN_DEFAULT uint32 = 0xFFFFFFFF

	FWPM_SESSION_FLAG_DYNAMIC uint32 = 0x00000001

	FWPM_PROVIDER_FLAG_PERSISTENT uint32 = 0x00000001
	FWPM_SUBLAYER_FLAG_PERSISTENT uint32 = 0x00000001

	FWPM_FILTER_FLAG_NONE              uint32 = 0x00000000
	FWPM_FILTER_FLAG_PERSISTENT        uint32 = 0x00000001
	FWPM_FILTER_FLAG_BOOTTIME          uint32 = 0x00000002
	FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT uint32 = 0x00000008
	FWPM_FILTER_FLAG_INDEXED           uint32 = 0x00000040

	FWP_MATCH_EQUAL         uint32 = 0
	FWP_MATCH_FLAGS_ALL_SET uint32 = 6

	FWP_CONDITION_FLAG_IS_LOOPBACK uint32 = 0x00000001

	FWP_EMPTY                    uint32 = 0
	FWP_UINT8                    uint32 = 1
	FWP_UINT16                   uint32 = 2
	FWP_UINT32                   uint32 = 3
	FWP_UINT64                   uint32 = 4
	FWP_BYTE_BLOB_TYPE           uint32 = 12
	FWP_SID                      uint32 = 13
	FWP_SECURITY_DESCRIPTOR_TYPE uint32 = 14
	FWP_V4_ADDR_MASK             uint32 = 256
	FWP_V6_ADDR_MASK             uint32 = 257

	FWP_ACTION_FLAG_TERMINATING uint32 = 0x00001000
	FWP_ACTION_BLOCK            uint32 = 0x00000001 | FWP_ACTION_FLAG_TERMINATING
	FWP_ACTION_PERMIT           uint32 = 0x00000002 | FWP_ACTION_FLAG_TERMINATING

	FWP_FILTER_ENUM_FULLY_CONTAINED uint32 = 0
	FWP_FILTER_ENUM_OVERLAPPING     uint32 = 1

	FWP_FILTER_ENUM_FLAG_INCLUDE_BOOTTIME uint32 = 0x00000008
	FWP_FILTER_ENUM_FLAG_INCLUDE_DISABLED uint32 = 0x00000010

	FWP_E_ALREADY_EXISTS    uintptr = 0x80320009
	FWP_E_FILTER_NOT_FOUND  uintptr = 0x80320003
	FWP_E_SUBLAYER_NOT_FOUND uintptr = 0x80320007
	FWP_E_PROVIDER_NOT_FOUND uintptr = 0x80320005

	IPPROTO_TCP uint8 = 6
	IPPROTO_UDP uint8 = 17
)

var (
	// SNCProviderKey is the fixed WFP provider GUID owned exclusively by SNC.
	SNCProviderKey = windows.GUID{
		Data1: 0x7b3e9f10,
		Data2: 0x4c21,
		Data3: 0x4e88,
		Data4: [8]byte{0x91, 0x0a, 0x53, 0x4e, 0x43, 0x50, 0x52, 0x4f},
	}
	// SNCSubLayerKey is the fixed WFP sublayer GUID owned exclusively by SNC.
	SNCSubLayerKey = windows.GUID{
		Data1: 0x7b3e9f11,
		Data2: 0x4c21,
		Data3: 0x4e88,
		Data4: [8]byte{0x91, 0x0a, 0x53, 0x4e, 0x43, 0x53, 0x55, 0x42},
	}

	FWPM_LAYER_ALE_AUTH_CONNECT_V4 = windows.GUID{
		Data1: 0xc38d57d1,
		Data2: 0x05a7,
		Data3: 0x4c33,
		Data4: [8]byte{0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82},
	}
	FWPM_LAYER_ALE_AUTH_CONNECT_V6 = windows.GUID{
		Data1: 0x4a72393b,
		Data2: 0x319f,
		Data3: 0x44bc,
		Data4: [8]byte{0x84, 0xc3, 0xba, 0x54, 0xdc, 0xb3, 0xb6, 0xb4},
	}
	FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4 = windows.GUID{
		Data1: 0xe1cd9fe7,
		Data2: 0xf4b5,
		Data3: 0x4273,
		Data4: [8]byte{0x96, 0xc0, 0x59, 0x2e, 0x48, 0x7b, 0x86, 0x50},
	}
	FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6 = windows.GUID{
		Data1: 0xa3b42c97,
		Data2: 0x9f04,
		Data3: 0x4672,
		Data4: [8]byte{0xb8, 0x7e, 0xce, 0xe9, 0xc4, 0x83, 0x25, 0x7f},
	}

	FWPM_CONDITION_ALE_APP_ID = windows.GUID{
		Data1: 0xd78e1e87,
		Data2: 0x8644,
		Data3: 0x4ea5,
		Data4: [8]byte{0x94, 0x37, 0xd8, 0x09, 0xec, 0xef, 0xc9, 0x71},
	}
	FWPM_CONDITION_ALE_USER_ID = windows.GUID{
		Data1: 0xaf043a0a,
		Data2: 0xb34d,
		Data3: 0x4f86,
		Data4: [8]byte{0x97, 0x9c, 0xc9, 0x03, 0x71, 0xaf, 0x6e, 0x66},
	}
	FWPM_CONDITION_IP_LOCAL_INTERFACE = windows.GUID{
		Data1: 0x4cd62a49,
		Data2: 0x59c3,
		Data3: 0x4969,
		Data4: [8]byte{0xb7, 0xf3, 0xbd, 0xa5, 0xd3, 0x28, 0x90, 0xa4},
	}
	FWPM_CONDITION_IP_LOCAL_ADDRESS = windows.GUID{
		Data1: 0xd9ee00de,
		Data2: 0xc1ef,
		Data3: 0x4617,
		Data4: [8]byte{0xbf, 0xe3, 0xff, 0xd8, 0xf5, 0xa0, 0x89, 0x57},
	}
	FWPM_CONDITION_IP_LOCAL_PORT = windows.GUID{
		Data1: 0x0c1ba1af,
		Data2: 0x5765,
		Data3: 0x453f,
		Data4: [8]byte{0xaf, 0x22, 0xa8, 0xf7, 0x91, 0xac, 0x77, 0x5b},
	}
	FWPM_CONDITION_FLAGS = windows.GUID{
		Data1: 0x632ce23b,
		Data2: 0x5167,
		Data3: 0x435c,
		Data4: [8]byte{0x86, 0xd7, 0xe9, 0x03, 0x68, 0x4a, 0xa8, 0x0c},
	}
	FWPM_CONDITION_IP_REMOTE_ADDRESS = windows.GUID{
		Data1: 0xb235ae9a,
		Data2: 0x1d64,
		Data3: 0x49b8,
		Data4: [8]byte{0xa4, 0x4c, 0x5f, 0xf3, 0xd9, 0x09, 0x50, 0x45},
	}
	FWPM_CONDITION_IP_REMOTE_PORT = windows.GUID{
		Data1: 0xc35a604d,
		Data2: 0xd22b,
		Data3: 0x4e1a,
		Data4: [8]byte{0x91, 0xb4, 0x68, 0xf6, 0x74, 0xee, 0x67, 0x4b},
	}
	FWPM_CONDITION_IP_PROTOCOL = windows.GUID{
		Data1: 0x3971ef2b,
		Data2: 0x623e,
		Data3: 0x4f9a,
		Data4: [8]byte{0x8c, 0xb1, 0x6e, 0x79, 0xb8, 0x06, 0xb9, 0xa7},
	}
)

type FWPM_DISPLAY_DATA0 struct {
	Name        *uint16
	Description *uint16
}

type FWP_BYTE_BLOB struct {
	Size uint32
	Data *uint8
}

type FWPM_SESSION0 struct {
	SessionKey           windows.GUID
	DisplayData          FWPM_DISPLAY_DATA0
	Flags                uint32
	TxnWaitTimeoutInMSec uint32
	ProcessId            uint32
	Sid                  *windows.SID
	Username             *uint16
	KernelMode           int32
}

type FWPM_PROVIDER0 struct {
	ProviderKey  windows.GUID
	DisplayData  FWPM_DISPLAY_DATA0
	Flags        uint32
	ProviderData FWP_BYTE_BLOB
	ServiceName  *uint16
}

type FWPM_SUBLAYER0 struct {
	SubLayerKey  windows.GUID
	DisplayData  FWPM_DISPLAY_DATA0
	Flags        uint32
	ProviderKey  *windows.GUID
	ProviderData FWP_BYTE_BLOB
	Weight       uint16
}

type FWP_VALUE0 struct {
	Type  uint32
	Value uintptr
}

type FWP_CONDITION_VALUE0 FWP_VALUE0

type FWP_V4_ADDR_AND_MASK struct {
	Addr uint32
	Mask uint32
}

type FWP_V6_ADDR_AND_MASK struct {
	Addr         [16]byte
	PrefixLength uint8
}

type FWPM_FILTER_CONDITION0 struct {
	FieldKey       windows.GUID
	MatchType      uint32
	ConditionValue FWP_CONDITION_VALUE0
}

type FWPM_ACTION0 struct {
	Type  uint32
	Value windows.GUID
}

type FWPM_FILTER0 struct {
	FilterKey           windows.GUID
	DisplayData         FWPM_DISPLAY_DATA0
	Flags               uint32
	ProviderKey         *windows.GUID
	ProviderData        FWP_BYTE_BLOB
	LayerKey            windows.GUID
	SubLayerKey         windows.GUID
	Weight              FWP_VALUE0
	NumFilterConditions uint32
	FilterCondition     *FWPM_FILTER_CONDITION0
	Action              FWPM_ACTION0
	Offset1             [4]byte // alignment padding for 8-byte aligned rawContext/providerContextKey union
	Context             windows.GUID
	Reserved            *windows.GUID
	FilterId            uint64
	EffectiveWeight     FWP_VALUE0
}

type FWPM_FILTER_ENUM_TEMPLATE0 struct {
	ProviderKey             *windows.GUID
	LayerKey                windows.GUID
	EnumType                uint32
	Flags                   uint32
	ProviderContextTemplate uintptr
	NumFilterConditions     uint32
	FilterCondition         *FWPM_FILTER_CONDITION0
	ActionMask              uint32
	CallOutKey              *windows.GUID
}

// IPv4ToHostUint32 converts an IPv4 address to host-byte-order uint32 expected by FWP_V4_ADDR_AND_MASK.
func IPv4ToHostUint32(ip net.IP) (uint32, bool) {
	v4 := ip.To4()
	if v4 == nil {
		return 0, false
	}
	return binary.BigEndian.Uint32(v4), true
}
