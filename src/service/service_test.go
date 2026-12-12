//go:build windows

package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
	"unsafe"

	"github.com/vital/snc/core"
	"golang.org/x/sys/windows"
)

func TestHealthMonitorAndUplinkTracker(t *testing.T) {
	ut := newUplinkTracker(nil)
	if ut.Get() != nil {
		t.Fatal("expected nil initial uplink")
	}
	mon := NewNetworkHealthMonitor(&core.PoolPolicy{SystemWideDefault: true}, nil, ut, []string{"203.0.113.10"})
	mon.RecordHeal("восстановлены /32-маршруты")
	snap := mon.Snapshot()
	if snap == nil || snap.AutoHealCount != 1 || snap.LastHealReason == "" {
		t.Fatalf("unexpected health snapshot after RecordHeal: %+v", snap)
	}
	if got := redactServiceLine("connect 203.0.113.10:443 failed", []string{"203.0.113.10"}); got != "connect <vpn-endpoint>:443 failed" {
		t.Fatalf("redactServiceLine leaked endpoint: %q", got)
	}
}

func TestSncLiveConfigLayout(t *testing.T) {
	var cfg SncLiveConfig
	if got := unsafe.Sizeof(cfg); got != 68 {
		t.Fatalf("sizeof(SncLiveConfig) = %d, want 68 (must match snc_env_guard.c)", got)
	}
	if got := unsafe.Offsetof(cfg.PhysIfIndex); got != 64 {
		t.Fatalf("offsetof(PhysIfIndex) = %d, want 64", got)
	}
}

func TestSharedStatePublisherTombstoneAndModeSwitch(t *testing.T) {
	pub, err := NewSharedStatePublisher()
	if err != nil {
		t.Fatalf("NewSharedStatePublisher failed: %v", err)
	}
	pub.useLocal = true
	defer pub.Close()

	if err := pub.PublishPoolState(0, "10.240.0.2", 9, 4242, nil); err != nil {
		t.Fatalf("PublishPoolState failed: %v", err)
	}
	pid := uint32(os.Getpid())
	if err := pub.PublishPidPoolConfig(pid, shmModePool2, 0); err != nil {
		t.Fatalf("PublishPidPoolConfig(MODE_POOL2) failed: %v", err)
	}
	if cfg := readShmConfig(pub.pidRegions[pid].view); cfg.Magic != sncShmMagic || cfg.Mode != shmModePool2 {
		t.Fatalf("unexpected pid cfg after POOL2 publish: %+v", cfg)
	}
	if err := pub.PublishPidPoolConfig(pid, shmModePool1, 0); err != nil {
		t.Fatalf("PublishPidPoolConfig(MODE_POOL1) failed: %v", err)
	}
	if cfg := readShmConfig(pub.pidRegions[pid].view); cfg.Magic != sncShmMagic || cfg.Mode != shmModePool1 {
		t.Fatalf("unexpected pid cfg after live switch to POOL1: %+v", cfg)
	}

	liveView := pub.live.view
	poolView := pub.poolRegions[0].view
	pub.ClearLiveState()
	if cfg := readShmConfig(liveView); cfg.Magic != 0 {
		t.Fatalf("expected ClearLiveState tombstone Magic==0 on live view, got 0x%x", cfg.Magic)
	}
	if cfg := readShmConfig(poolView); cfg.Magic != 0 {
		t.Fatalf("expected ClearLiveState tombstone Magic==0 on pool0 view, got 0x%x", cfg.Magic)
	}
}

func TestProcessWatcherClassifySystemWideVsPointMode(t *testing.T) {
	pol := &core.PoolPolicy{
		SystemWideDefault: true,
		Pool1Apps:         []string{`C:\Apps\Yandex\browser.exe`},
		Pool2Apps:         []string{`C:\Apps\Direct\bank.exe`},
		ExtraPools: []core.VpnPoolSpec{
			{
				ID:   "pool2",
				Apps: []string{`C:\Apps\Extra\app.exe`},
			},
		},
	}

	wSys := NewProcessWatcher(pol, "", nil, nil)
	if _, matched, _ := wSys.classifyImagePath(`C:\Apps\Yandex\browser.exe`); matched {
		t.Fatalf("expected slot-0 Pool1Apps not to be injected in SystemWideDefault mode")
	}
	tgtDirect, matched, _ := wSys.classifyImagePath(`C:\Apps\Direct\bank.exe`)
	if !matched || tgtDirect.mode != shmModePool2 {
		t.Fatalf("expected Pool2Apps -> MODE_POOL2 in SystemWideDefault mode, got matched=%v tgt=%+v", matched, tgtDirect)
	}
	tgtExtra, matched, _ := wSys.classifyImagePath(`C:\Apps\Extra\app.exe`)
	if !matched || tgtExtra.mode != shmModePool1 || tgtExtra.slot != 1 {
		t.Fatalf("expected ExtraPools slot-1 -> MODE_POOL1 slot=1, got matched=%v tgt=%+v", matched, tgtExtra)
	}

	polPoint := *pol
	polPoint.SystemWideDefault = false
	wPoint := NewProcessWatcher(&polPoint, "", nil, nil)
	tgtP1, matched, _ := wPoint.classifyImagePath(`C:\Apps\Yandex\browser.exe`)
	if !matched || tgtP1.mode != shmModePool1 || tgtP1.slot != 0 {
		t.Fatalf("expected Pool1Apps -> MODE_POOL1 slot=0 in Point mode, got matched=%v tgt=%+v", matched, tgtP1)
	}
}

func TestReadPESizeOfImage(t *testing.T) {
	dir := t.TempDir()
	validPE := filepath.Join(dir, "valid.dll")
	buf := make([]byte, 0x200)
	buf[0] = 'M'
	buf[1] = 'Z'
	const peOff = 0x80
	binary.LittleEndian.PutUint32(buf[0x3C:0x40], peOff)
	buf[peOff+0] = 'P'
	buf[peOff+1] = 'E'
	buf[peOff+2] = 0
	buf[peOff+3] = 0
	binary.LittleEndian.PutUint32(buf[peOff+8:peOff+12], 0x6B190861)
	binary.LittleEndian.PutUint16(buf[peOff+24:peOff+26], 0x20B)
	binary.LittleEndian.PutUint32(buf[peOff+24+56:peOff+24+60], 114688)
	if err := os.WriteFile(validPE, buf, 0600); err != nil {
		t.Fatalf("write validPE: %v", err)
	}
	soi, ok := readPESizeOfImage(validPE)
	if !ok || soi != 114688 {
		t.Fatalf("readPESizeOfImage(validPE) = (%d, %v), want (114688, true)", soi, ok)
	}
	stamp, soi2, ok2 := readPEStampAndSize(validPE)
	if !ok2 || stamp != 0x6B190861 || soi2 != 114688 {
		t.Fatalf("readPEStampAndSize(validPE) = (0x%x, %d, %v), want (0x6B190861, 114688, true)", stamp, soi2, ok2)
	}

	// Same SizeOfImage (114688), different TimeDateStamp must be distinguishable.
	olderBuf := append([]byte(nil), buf...)
	binary.LittleEndian.PutUint32(olderBuf[peOff+8:peOff+12], 0x6B165F7A)
	oldStamp, oldSOI, oldOK := parsePEHeaderStampAndSize(olderBuf)
	if !oldOK || oldSOI != soi2 || oldStamp == stamp || oldStamp != 0x6B165F7A {
		t.Fatalf("expected different TimeDateStamp for identical SizeOfImage: got (0x%x, %d, %v)", oldStamp, oldSOI, oldOK)
	}

	badPE := filepath.Join(dir, "bad.dll")
	if err := os.WriteFile(badPE, []byte("not-a-pe"), 0600); err != nil {
		t.Fatalf("write badPE: %v", err)
	}
	if soi, ok := readPESizeOfImage(badPE); ok || soi != 0 {
		t.Fatalf("expected badPE rejection, got (%d, %v)", soi, ok)
	}
}

func TestServiceErrorClassificationHelpers(t *testing.T) {
	if !isServiceNotExistErr(windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		t.Fatal("expected ERROR_SERVICE_DOES_NOT_EXIST to be recognized")
	}
	if !isServiceNotExistErr(fmt.Errorf("wrap: %w", windows.ERROR_SERVICE_DOES_NOT_EXIST)) {
		t.Fatal("expected wrapped ERROR_SERVICE_DOES_NOT_EXIST to be recognized")
	}
	if isServiceNotExistErr(errors.New("access denied")) {
		t.Fatal("unexpected match for unrelated error")
	}

	if !isServiceMarkedForDeleteErr(windows.ERROR_SERVICE_MARKED_FOR_DELETE) {
		t.Fatal("expected ERROR_SERVICE_MARKED_FOR_DELETE to be recognized")
	}
	if !isServiceMarkedForDeleteErr(errors.New("The specified service has been marked for deletion.")) {
		t.Fatal("expected text match for marked-for-deletion error")
	}
	if isServiceMarkedForDeleteErr(errors.New("access denied")) {
		t.Fatal("unexpected match for unrelated error")
	}
}

func TestShouldLogEngineLine(t *testing.T) {
	if shouldLogEngineLine("") || shouldLogEngineLine("   ") {
		t.Fatal("expected blank line to be suppressed")
	}
	routine := []string{
		"2026/12/08 08:27:52.302691 from udp:10.240.0.2:52323 accepted udp:10.240.0.2:5355 [tun-in -> proxy]",
		"2026/12/08 08:27:52.302691 from tcp:10.240.0.2:51059 accepted tcp:1.1.1.1:443 [tun-in -> direct]",
	}
	for _, ln := range routine {
		if shouldLogEngineLine(ln) {
			t.Errorf("expected routine access log line to be suppressed: %q", ln)
		}
	}
	important := []string{
		"2026/12/08 08:27:52.305273 [Warning] core: Xray 26.11.9 started",
		"2026/12/08 08:27:56.599197 Creating adapter",
		"2026/12/08 08:27:56.531954 Failed to find matching adapter name",
		"accepted tcp: connection timeout error",
	}
	for _, ln := range important {
		if !shouldLogEngineLine(ln) {
			t.Errorf("expected important engine log line to be kept: %q", ln)
		}
	}
}

func TestSetPhysicalUplinkPropagatesToModePool2PidRegions(t *testing.T) {
	pub, err := NewSharedStatePublisher()
	if err != nil {
		t.Fatalf("NewSharedStatePublisher: %v", err)
	}
	pub.useLocal = true
	defer pub.Close()

	pol := &core.PoolPolicy{
		VpnServerIPs: []string{"203.0.113.10"},
	}
	if err := pub.PublishPoolState(0, "10.240.0.2", 42, 1234, pol); err != nil {
		t.Fatalf("PublishPoolState: %v", err)
	}
	pub.SetPhysicalUplink(7)

	const directPID uint32 = 90001
	const pool1PID uint32 = 90002
	if err := pub.PublishPidPoolConfig(directPID, shmModePool2, 0); err != nil {
		t.Fatalf("PublishPidPoolConfig(directPID): %v", err)
	}
	if err := pub.PublishPidPoolConfig(pool1PID, shmModePool1, 0); err != nil {
		t.Fatalf("PublishPidPoolConfig(pool1PID): %v", err)
	}

	gotDirectInitial := readShmConfig(pub.pidRegions[directPID].view)
	if gotDirectInitial.PhysIfIndex != 7 || gotDirectInitial.Mode != shmModePool2 {
		t.Fatalf("unexpected initial direct PID config: %+v", gotDirectInitial)
	}

	// Simulate Windows sleep/resume changing physical NIC ifIndex from 7 to 19.
	pub.SetPhysicalUplink(19)

	gotDirectAfter := readShmConfig(pub.pidRegions[directPID].view)
	if gotDirectAfter.PhysIfIndex != 19 || gotDirectAfter.Mode != shmModePool2 {
		t.Fatalf("expected PhysIfIndex=19 propagated to MODE_POOL2 PID region, got %+v", gotDirectAfter)
	}
	gotPool1After := readShmConfig(pub.pidRegions[pool1PID].view)
	if gotPool1After.Mode != shmModePool1 || gotPool1After.PhysIfIndex == 19 {
		t.Fatalf("expected MODE_POOL1 PID region untouched by SetPhysicalUplink, got %+v", gotPool1After)
	}
}

func TestAllocatePoolRelayPorts(t *testing.T) {
	// Single pool: no loopback relay port should be allocated or opened.
	if got := allocatePoolRelayPorts([]core.VpnPoolSpec{{ID: "pool1"}}); got != nil {
		t.Fatalf("expected nil relay ports for single pool, got %+v", got)
	}

	// Occupy preferred port 10811 if it is currently free on this host to force fallback too.
	if busy, err := net.Listen("tcp4", "127.0.0.1:10811"); err == nil {
		defer busy.Close()
	}

	ports := allocatePoolRelayPorts([]core.VpnPoolSpec{
		{ID: "pool1"},
		{ID: "pool2"},
	})
	if len(ports) != 2 {
		t.Fatalf("expected 2 relay ports for 2 pools, got %+v", ports)
	}
	if ports["pool1"] == 0 || ports["pool2"] == 0 || ports["pool1"] == ports["pool2"] {
		t.Fatalf("expected distinct non-zero relay ports, got %+v", ports)
	}
	for id, port := range ports {
		ln, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", port))
		if err != nil {
			t.Fatalf("allocated port %d for %s is not bindable: %v", port, id, err)
		}
		_ = ln.Close()
	}
}
