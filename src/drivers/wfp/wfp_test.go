//go:build windows

package wfp

import (
	"net"
	"testing"
	"unsafe"
)

func TestWFPStructABI(t *testing.T) {
	if unsafe.Sizeof(uintptr(0)) != 8 {
		t.Skip("amd64 ABI check only")
	}

	checks := []struct {
		name string
		got  uintptr
		want uintptr
	}{
		{"FWP_BYTE_BLOB", unsafe.Sizeof(FWP_BYTE_BLOB{}), 16},
		{"FWPM_DISPLAY_DATA0", unsafe.Sizeof(FWPM_DISPLAY_DATA0{}), 16},
		{"FWPM_SESSION0", unsafe.Sizeof(FWPM_SESSION0{}), 72},
		{"FWPM_PROVIDER0", unsafe.Sizeof(FWPM_PROVIDER0{}), 64},
		{"FWPM_SUBLAYER0", unsafe.Sizeof(FWPM_SUBLAYER0{}), 72},
		{"FWP_VALUE0", unsafe.Sizeof(FWP_VALUE0{}), 16},
		{"FWP_V4_ADDR_AND_MASK", unsafe.Sizeof(FWP_V4_ADDR_AND_MASK{}), 8},
		{"FWPM_FILTER_CONDITION0", unsafe.Sizeof(FWPM_FILTER_CONDITION0{}), 40},
		{"FWPM_ACTION0", unsafe.Sizeof(FWPM_ACTION0{}), 20},
		{"FWPM_FILTER0", unsafe.Sizeof(FWPM_FILTER0{}), 200},
		{"FWPM_FILTER_ENUM_TEMPLATE0", unsafe.Sizeof(FWPM_FILTER_ENUM_TEMPLATE0{}), 72},
	}
	for _, c := range checks {
		if c.got != c.want {
			t.Fatalf("%s size mismatch: got %d, want %d", c.name, c.got, c.want)
		}
	}

	var f FWPM_FILTER0
	if off := unsafe.Offsetof(f.Context); off != 152 {
		t.Fatalf("FWPM_FILTER0.Context offset mismatch: got %d, want 152", off)
	}
	if off := unsafe.Offsetof(f.FilterId); off != 176 {
		t.Fatalf("FWPM_FILTER0.FilterId offset mismatch: got %d, want 176", off)
	}
	var tmpl FWPM_FILTER_ENUM_TEMPLATE0
	if off := unsafe.Offsetof(tmpl.ActionMask); off != 56 {
		t.Fatalf("FWPM_FILTER_ENUM_TEMPLATE0.ActionMask offset mismatch: got %d, want 56", off)
	}
}

func TestIPv4ToHostUint32(t *testing.T) {
	v, ok := IPv4ToHostUint32(net.ParseIP("203.0.113.10"))
	if !ok {
		t.Fatal("expected valid IPv4")
	}
	if v != 0xCB00710A {
		t.Fatalf("unexpected host uint32: 0x%08x", v)
	}
	if _, ok := IPv4ToHostUint32(net.ParseIP("::1")); ok {
		t.Fatal("expected IPv6 to fail")
	}
}

func TestDeterministicGUIDAndFlags(t *testing.T) {
	g1 := deterministicGUID("p1-blk|1|0|c:\\app.exe")
	g2 := deterministicGUID("p1-blk|1|0|c:\\app.exe")
	g3 := deterministicGUID("p1-blk|2|0|c:\\app.exe")
	if g1 != g2 {
		t.Fatal("expected deterministic GUID to match")
	}
	if g1 == g3 {
		t.Fatal("expected distinct seeds to produce distinct GUIDs")
	}
}

func TestBuildServiceMatchSDReadOnly(t *testing.T) {
	sd, err := buildServiceMatchSD("BFE")
	if err != nil {
		t.Fatalf("buildServiceMatchSD(BFE) failed: %v", err)
	}
	if len(sd) < 20 {
		t.Fatalf("unexpectedly short SD length: %d", len(sd))
	}
}

func TestWFPWeightsInRange(t *testing.T) {
	weights := []uint8{weightPool1Block, weightXrayBlock, weightXrayPermit, weightPool2Tun, weightPool1Tun}
	for _, w := range weights {
		if w > 15 {
			t.Fatalf("WFP FWP_UINT8 weight %d exceeds max 15", w)
		}
	}
	if !(weightPool1Block < weightXrayPermit && weightXrayPermit < weightPool2Tun && weightPool2Tun < weightPool1Tun) {
		t.Fatalf("invalid WFP weight ordering: p1blk=%d xrayPerm=%d p2tun=%d p1tun=%d",
			weightPool1Block, weightXrayPermit, weightPool2Tun, weightPool1Tun)
	}
}
