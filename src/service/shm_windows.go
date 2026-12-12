//go:build windows

package main

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"sync"
	"unsafe"

	"github.com/vital/snc/core"
	"golang.org/x/sys/windows"
)

const (
	sncShmMagic   uint32 = 0x534E4331 // "SNC1"
	sncShmVersion uint32 = 1

	shmModeNone  uint32 = 0
	shmModePool1 uint32 = 1
	shmModePool2 uint32 = 2

	fileMapAllAccess uint32 = 0x000F001F
)

var (
	procRtlMoveMemory = kernel32.NewProc("RtlMoveMemory")
)

func writeShmConfig(view uintptr, cfg SncLiveConfig) {
	if view != 0 {
		_, _, _ = procRtlMoveMemory.Call(view, uintptr(unsafe.Pointer(&cfg)), unsafe.Sizeof(cfg))
	}
}

func readShmConfig(view uintptr) SncLiveConfig {
	var cfg SncLiveConfig
	if view != 0 {
		_, _, _ = procRtlMoveMemory.Call(uintptr(unsafe.Pointer(&cfg)), view, unsafe.Sizeof(cfg))
	}
	return cfg
}

// SncLiveConfig mirrors struct SncLiveConfig in snc_env_guard.c (68 bytes, identical on x86 and x64).
type SncLiveConfig struct {
	Magic        uint32
	Version      uint32
	Mode         uint32
	TunIPNet     uint32
	TunIfIndex   uint32
	XrayPID      uint32
	HideKey      uint32
	HideMask     uint32
	HasHideIP    uint32
	Generation   uint32
	ExtraTunIf   [3]uint32
	ExtraXrayPID [2]uint32
	ExtraTunIP1  uint32
	PhysIfIndex  uint32
}

type shmRegion struct {
	handle windows.Handle
	view   uintptr
	name   string
}

// SharedStatePublisher publishes per-pool TUN state (SNC_PoolState_<slot>),
// aggregate Direct-Pool hide state (SNC_LiveState_v1), and per-PID Pool mode
// into Windows named shared memory (Global\ when permitted, Local\ fallback in tests).
type SharedStatePublisher struct {
	mu          sync.Mutex
	sa          *windows.SecurityAttributes
	sd          *windows.SECURITY_DESCRIPTOR
	live        *shmRegion
	poolRegions [core.MaxVpnPools]*shmRegion
	poolConfigs [core.MaxVpnPools]SncLiveConfig
	pidRegions  map[uint32]*shmRegion
	pidModes    map[uint32]uint32
	generation  uint32
	physIfIndex uint32
	currentLive SncLiveConfig
	useLocal    bool
}

func (p *SharedStatePublisher) syncModePool2PidRegionsLocked() {
	for pid, reg := range p.pidRegions {
		if p.pidModes[pid] != shmModePool2 || reg == nil {
			continue
		}
		cfg := p.currentLive
		cfg.Magic = sncShmMagic
		cfg.Version = sncShmVersion
		cfg.Mode = shmModePool2
		cfg.PhysIfIndex = p.physIfIndex
		writeShmConfig(reg.view, cfg)
	}
}

// SetPhysicalUplink records the active physical IPv4 interface index so MODE_POOL2 (DIRECT) apps
// bind IP_UNICAST_IF to the physical NIC when system-wide 0.0.0.0/1 + 128.0.0.0/1 TUN routes are active.
func (p *SharedStatePublisher) SetPhysicalUplink(ifIndex uint32) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.physIfIndex = ifIndex
	p.generation++
	p.currentLive.PhysIfIndex = ifIndex
	p.currentLive.Generation = p.generation
	if p.live != nil {
		writeShmConfig(p.live.view, p.currentLive)
	}
	p.syncModePool2PidRegionsLocked()
}

func NewSharedStatePublisher() (*SharedStatePublisher, error) {
	sd, err := windows.SecurityDescriptorFromString("D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GR;;;WD)(A;;GR;;;AC)(A;;GR;;;S-1-15-2-2)")
	if err != nil {
		return nil, fmt.Errorf("SecurityDescriptorFromString: %w", err)
	}
	sa := &windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: sd,
		InheritHandle:      0,
	}
	return &SharedStatePublisher{
		sa:         sa,
		sd:         sd,
		pidRegions: make(map[uint32]*shmRegion),
		pidModes:   make(map[uint32]uint32),
	}, nil
}

// PublishLiveState updates primary pool slot 0 and aggregate SNC_LiveState_v1.
func (p *SharedStatePublisher) PublishLiveState(pol *core.PoolPolicy, tunIfIndex int, xrayPID uint32) error {
	tunIPStr, err := pol.TunLocalIP()
	if err != nil {
		return err
	}
	return p.PublishPoolState(0, tunIPStr, tunIfIndex, xrayPID, pol)
}

// PublishPoolState updates SNC_PoolState_<slot> and recomputes aggregate SNC_LiveState_v1.
func (p *SharedStatePublisher) PublishPoolState(poolSlot int, tunIPStr string, tunIfIndex int, xrayPID uint32, pol *core.PoolPolicy) error {
	if poolSlot < 0 || poolSlot >= core.MaxVpnPools {
		return fmt.Errorf("poolSlot %d out of range", poolSlot)
	}
	tunIPNet, ok := ipv4ToNetUint32(tunIPStr)
	if !ok {
		return fmt.Errorf("invalid TUN IP %q", tunIPStr)
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	p.generation++
	slotCfg := SncLiveConfig{
		Magic:      sncShmMagic,
		Version:    sncShmVersion,
		Mode:       shmModeNone,
		TunIPNet:   tunIPNet,
		TunIfIndex: uint32(tunIfIndex),
		XrayPID:    xrayPID,
		Generation: p.generation,
	}
	p.poolConfigs[poolSlot] = slotCfg
	slotName := fmt.Sprintf("SNC_PoolState_%d", poolSlot)
	if p.poolRegions[poolSlot] == nil {
		reg, err := p.openOrCreateRegion(slotName, slotCfg)
		if err != nil {
			return err
		}
		p.poolRegions[poolSlot] = reg
	} else {
		writeShmConfig(p.poolRegions[poolSlot].view, slotCfg)
	}

	return p.rebuildAggregateLocked(pol)
}

// ClearPoolState resets SNC_PoolState_<slot> and removes it from aggregate SNC_LiveState_v1.
func (p *SharedStatePublisher) ClearPoolState(poolSlot int, pol *core.PoolPolicy) {
	if poolSlot < 0 || poolSlot >= core.MaxVpnPools {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()

	p.generation++
	zero := SncLiveConfig{
		Magic:      sncShmMagic,
		Version:    sncShmVersion,
		Generation: p.generation,
	}
	p.poolConfigs[poolSlot] = SncLiveConfig{}
	if reg := p.poolRegions[poolSlot]; reg != nil {
		writeShmConfig(reg.view, zero)
	}
	_ = p.rebuildAggregateLocked(pol)
}

func (p *SharedStatePublisher) rebuildAggregateLocked(pol *core.PoolPolicy) error {
	var hideKey, hideMask, hasHide uint32
	if pol != nil && len(pol.VpnServerIPs) > 0 {
		if vpnNet, ok := ipv4ToNetUint32(pol.VpnServerIPs[0]); ok {
			var kb [4]byte
			if _, err := rand.Read(kb[:]); err != nil {
				return err
			}
			hideKey = binary.LittleEndian.Uint32(kb[:])
			hideMask = vpnNet ^ hideKey
			hasHide = 1
		}
	}

	p.generation++
	agg := SncLiveConfig{
		Magic:       sncShmMagic,
		Version:     sncShmVersion,
		Mode:        shmModeNone,
		TunIPNet:    p.poolConfigs[0].TunIPNet,
		TunIfIndex:  p.poolConfigs[0].TunIfIndex,
		XrayPID:     p.poolConfigs[0].XrayPID,
		HideKey:     hideKey,
		HideMask:    hideMask,
		HasHideIP:   hasHide,
		Generation:  p.generation,
		PhysIfIndex: p.physIfIndex,
	}
	if p.poolConfigs[1].TunIfIndex != 0 {
		agg.ExtraTunIf[0] = p.poolConfigs[1].TunIfIndex
		agg.ExtraXrayPID[0] = p.poolConfigs[1].XrayPID
		agg.ExtraTunIP1 = p.poolConfigs[1].TunIPNet
	}
	if p.poolConfigs[2].TunIfIndex != 0 {
		agg.ExtraTunIf[1] = p.poolConfigs[2].TunIfIndex
		agg.ExtraXrayPID[1] = p.poolConfigs[2].XrayPID
	}
	if p.poolConfigs[3].TunIfIndex != 0 {
		agg.ExtraTunIf[2] = p.poolConfigs[3].TunIfIndex
	}

	p.currentLive = agg
	if p.live == nil {
		reg, err := p.openOrCreateRegion("SNC_LiveState_v1", agg)
		if err != nil {
			return err
		}
		p.live = reg
	} else {
		writeShmConfig(p.live.view, agg)
	}
	p.syncModePool2PidRegionsLocked()
	return nil
}

// PublishPidConfig creates/updates SNC_PidCfg_<pid> for Pool 1 (slot 0) or Direct Pool 2.
func (p *SharedStatePublisher) PublishPidConfig(pid uint32, mode uint32) error {
	return p.PublishPidPoolConfig(pid, mode, 0)
}

// PublishPidPoolConfig creates/updates SNC_PidCfg_<pid> bound to a specific VPN pool slot
// (when mode == shmModePool1) or Direct Pool (when mode == shmModePool2).
func (p *SharedStatePublisher) PublishPidPoolConfig(pid uint32, mode uint32, poolSlot int) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	var cfg SncLiveConfig
	if mode == shmModePool1 {
		if poolSlot < 0 || poolSlot >= core.MaxVpnPools {
			poolSlot = 0
		}
		cfg = p.poolConfigs[poolSlot]
		if cfg.TunIfIndex == 0 && poolSlot == 0 {
			cfg = p.currentLive
		}
		cfg.Magic = sncShmMagic
		cfg.Version = sncShmVersion
		cfg.Mode = shmModePool1
		cfg.HideKey = 0
		cfg.HideMask = 0
		cfg.HasHideIP = 0
		// Pass 1-based pool slot via ExtraTunIP1 in per-PID handshake so snc_env_guard.c subscribes to SNC_PoolState_<slot>.
		cfg.ExtraTunIP1 = uint32(poolSlot + 1)
	} else {
		cfg = p.currentLive
		cfg.Magic = sncShmMagic
		cfg.Version = sncShmVersion
		cfg.Mode = mode
		cfg.PhysIfIndex = p.physIfIndex
	}

	if p.pidModes == nil {
		p.pidModes = make(map[uint32]uint32)
	}
	p.pidModes[pid] = mode
	if existing, ok := p.pidRegions[pid]; ok {
		writeShmConfig(existing.view, cfg)
		return nil
	}
	reg, err := p.openOrCreateRegion(fmt.Sprintf("SNC_PidCfg_%d", pid), cfg)
	if err != nil {
		return err
	}
	p.pidRegions[pid] = reg
	return nil
}

// RemovePidConfig tombstones and closes SNC_PidCfg_<pid> when a tracked process exits.
func (p *SharedStatePublisher) RemovePidConfig(pid uint32) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.pidModes, pid)
	if reg, ok := p.pidRegions[pid]; ok {
		writeShmConfig(reg.view, SncLiveConfig{})
		closeShmRegion(reg)
		delete(p.pidRegions, pid)
	}
}

// ClearLiveState writes Magic=0 tombstones across all live/pool/per-PID regions and closes per-PID mappings
// so already-injected DLLs immediately transition out of stale Pool modes when the service stops or reloads.
func (p *SharedStatePublisher) ClearLiveState() {
	p.mu.Lock()
	defer p.mu.Unlock()

	zero := SncLiveConfig{}
	for pid, reg := range p.pidRegions {
		writeShmConfig(reg.view, zero)
		closeShmRegion(reg)
		delete(p.pidRegions, pid)
		delete(p.pidModes, pid)
	}
	p.generation++
	for i := range p.poolRegions {
		p.poolConfigs[i] = zero
		if p.poolRegions[i] != nil {
			writeShmConfig(p.poolRegions[i].view, zero)
		}
	}
	p.currentLive = zero
	if p.live != nil {
		writeShmConfig(p.live.view, zero)
	}
}

// Close releases all shared memory views and mapping handles.
func (p *SharedStatePublisher) Close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for pid, reg := range p.pidRegions {
		closeShmRegion(reg)
		delete(p.pidRegions, pid)
		delete(p.pidModes, pid)
	}
	for i := range p.poolRegions {
		if p.poolRegions[i] != nil {
			closeShmRegion(p.poolRegions[i])
			p.poolRegions[i] = nil
		}
	}
	if p.live != nil {
		closeShmRegion(p.live)
		p.live = nil
	}
}

func (p *SharedStatePublisher) openOrCreateRegion(baseName string, cfg SncLiveConfig) (*shmRegion, error) {
	prefixes := []string{`Global\`, `Local\`}
	if p.useLocal {
		prefixes = []string{`Local\`}
	}
	var lastErr error
	for _, prefix := range prefixes {
		fullName := prefix + baseName
		name16, err := windows.UTF16PtrFromString(fullName)
		if err != nil {
			return nil, err
		}
		sa := p.sa
		if prefix == `Local\` {
			sa = nil
		}
		hMap, callErr := windows.CreateFileMapping(
			windows.InvalidHandle,
			sa,
			windows.PAGE_READWRITE,
			0,
			uint32(unsafe.Sizeof(SncLiveConfig{})),
			name16,
		)
		if hMap == 0 {
			lastErr = callErr
			if prefix == `Global\` && callErr == windows.ERROR_ACCESS_DENIED {
				p.useLocal = true
				continue
			}
			return nil, fmt.Errorf("CreateFileMapping(%s): %w", fullName, callErr)
		}
		view, mapErr := windows.MapViewOfFile(hMap, fileMapAllAccess, 0, 0, unsafe.Sizeof(SncLiveConfig{}))
		if view == 0 {
			_ = windows.CloseHandle(hMap)
			return nil, fmt.Errorf("MapViewOfFile(%s): %w", fullName, mapErr)
		}
		writeShmConfig(view, cfg)
		return &shmRegion{
			handle: hMap,
			view:   view,
			name:   fullName,
		}, nil
	}
	return nil, lastErr
}

func closeShmRegion(r *shmRegion) {
	if r == nil {
		return
	}
	if r.view != 0 {
		_ = windows.UnmapViewOfFile(r.view)
		r.view = 0
	}
	if r.handle != 0 {
		_ = windows.CloseHandle(r.handle)
		r.handle = 0
	}
}

func ipv4ToNetUint32(s string) (uint32, bool) {
	ip := net.ParseIP(strings.TrimSpace(s)).To4()
	if ip == nil {
		return 0, false
	}
	return binary.LittleEndian.Uint32(ip), true
}
