//go:build windows

package wfp

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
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
		{"FWP_V6_ADDR_AND_MASK", unsafe.Sizeof(FWP_V6_ADDR_AND_MASK{}), 17},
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
	weights := []uint8{
		weightGlobalBlock,
		weightPool1Block,
		weightXrayBlock,
		weightGlobalSafePermit,
		weightSystemWideTun,
		weightXrayPermit,
		weightPool2Tun,
		weightPool1Tun,
	}
	for _, w := range weights {
		if w > 15 {
			t.Fatalf("WFP FWP_UINT8 weight %d exceeds max 15", w)
		}
	}
	if !(weightGlobalBlock < weightPool1Block &&
		weightPool1Block < weightGlobalSafePermit &&
		weightGlobalSafePermit < weightSystemWideTun &&
		weightSystemWideTun < weightXrayPermit &&
		weightXrayPermit < weightPool2Tun &&
		weightPool2Tun < weightPool1Tun) {
		t.Fatalf("invalid WFP weight ordering: gblk=%d p1blk=%d gsafe=%d swtun=%d xrayPerm=%d p2tun=%d p1tun=%d",
			weightGlobalBlock, weightPool1Block, weightGlobalSafePermit, weightSystemWideTun, weightXrayPermit, weightPool2Tun, weightPool1Tun)
	}
}

func TestWFPLoopbackAndLocalAddressConstants(t *testing.T) {
	if FWP_MATCH_FLAGS_ALL_SET != 6 {
		t.Fatalf("FWP_MATCH_FLAGS_ALL_SET = %d, want 6", FWP_MATCH_FLAGS_ALL_SET)
	}
	if FWP_CONDITION_FLAG_IS_LOOPBACK != 0x00000001 {
		t.Fatalf("FWP_CONDITION_FLAG_IS_LOOPBACK = 0x%x, want 0x1", FWP_CONDITION_FLAG_IS_LOOPBACK)
	}
	if FWPM_CONDITION_IP_LOCAL_ADDRESS.Data1 != 0xd9ee00de {
		t.Fatalf("unexpected FWPM_CONDITION_IP_LOCAL_ADDRESS GUID: %+v", FWPM_CONDITION_IP_LOCAL_ADDRESS)
	}
	if FWPM_CONDITION_IP_LOCAL_PORT.Data1 != 0x0c1ba1af {
		t.Fatalf("unexpected FWPM_CONDITION_IP_LOCAL_PORT GUID: %+v", FWPM_CONDITION_IP_LOCAL_PORT)
	}
	if FWPM_CONDITION_FLAGS.Data1 != 0x632ce23b {
		t.Fatalf("unexpected FWPM_CONDITION_FLAGS GUID: %+v", FWPM_CONDITION_FLAGS)
	}
	// Ensure IPv6 DNS port-53 block weight strictly dominates local IPv6 permit weight (fe80::/10).
	if weightXrayPermit <= weightGlobalSafePermit {
		t.Fatalf("expected weightXrayPermit (%d) > weightGlobalSafePermit (%d) for IPv6 DNS block", weightXrayPermit, weightGlobalSafePermit)
	}
}

func TestIsAppFileMissingErr(t *testing.T) {
	missingCases := []error{
		&wfpCallError{Name: "FwpmGetAppIdFromFileName0", Code: uint32(windows.ERROR_FILE_NOT_FOUND)},
		fmt.Errorf("wrap: %w", &wfpCallError{Name: "FwpmGetAppIdFromFileName0", Code: uint32(windows.ERROR_PATH_NOT_FOUND)}),
		&wfpCallError{Name: "FwpmGetAppIdFromFileName0", Code: uint32(windows.ERROR_INVALID_DRIVE)},
		&wfpCallError{Name: "FwpmGetAppIdFromFileName0", Code: uint32(windows.ERROR_NOT_READY)},
		os.ErrNotExist,
	}
	for _, err := range missingCases {
		if !isAppFileMissingErr(err) {
			t.Errorf("isAppFileMissingErr(%v) = false, want true", err)
		}
	}

	nonMissing := []error{
		nil,
		&wfpCallError{Name: "FwpmGetAppIdFromFileName0", Code: uint32(windows.ERROR_ACCESS_DENIED)},
		&wfpCallError{Name: "FwpmFilterDeleteById0", Code: uint32(FWP_E_FILTER_NOT_FOUND)},
		errors.New("unrelated error"),
	}
	for _, err := range nonMissing {
		if isAppFileMissingErr(err) {
			t.Errorf("isAppFileMissingErr(%v) = true, want false", err)
		}
	}
}

func TestFwpmGetOptionalAppIdSkipsMissingFile(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "nonexistent", "service_update.exe")
	blob, ok, err := fwpmGetOptionalAppId(missing)
	if err != nil {
		t.Fatalf("fwpmGetOptionalAppId(%q) unexpected error: %v", missing, err)
	}
	if ok || blob != nil {
		t.Fatalf("expected missing executable to be skipped cleanly, got ok=%v blob=%v", ok, blob)
	}
}
