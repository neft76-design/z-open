//go:build windows

package wfp

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"unsafe"

	"github.com/vital/snc/core"
	"golang.org/x/sys/windows"
)

const (
	weightGlobalBlock      uint8 = 1
	weightPool1Block       uint8 = 2
	weightXrayBlock        uint8 = 2
	weightGlobalSafePermit uint8 = 4
	weightSystemWideTun    uint8 = 5
	weightXrayPermit       uint8 = 6
	weightPool2Tun         uint8 = 8
	weightPool1Tun         uint8 = 12
)

// BarrierStatus summarizes active SNC-owned filters read back from BFE.
type BarrierStatus struct {
	ProviderPresent   bool `json:"provider_present"`
	SubLayerPresent   bool `json:"sublayer_present"`
	BootTimeFilters   int  `json:"boottime_filters"`
	PersistentFilters int  `json:"persistent_filters"`
	TunnelFilters     int  `json:"tunnel_filters"`
	TotalSNCFilters   int  `json:"total_snc_filters"`
}

// Manager owns SNC's WFP provider, sublayer, static boot/persistent barriers,
// and dynamic per-pool TUN-LUID permits. It never touches non-SNC filters.
type Manager struct {
	mu                   sync.Mutex
	poolEngines          map[string]uintptr
	poolLUIDs            map[string]uint64
	dynApps              map[string]bool
	directDynEngine      uintptr
	dynDirectPaths       map[string]string
	dynDirectKillPermits map[string]bool
}

func NewManager() *Manager {
	return &Manager{
		poolEngines:          make(map[string]uintptr),
		poolLUIDs:            make(map[string]uint64),
		dynApps:              make(map[string]bool),
		dynDirectPaths:       make(map[string]string),
		dynDirectKillPermits: make(map[string]bool),
	}
}

type endpointKey struct {
	ip   string
	port uint16
}

// ApplyStaticBarriers installs separate BOOTTIME and PERSISTENT filter sets
// in a single WFP transaction across all configured VPN pools:
//  1. Each VPN pool's EXE paths and Windows services -> BLOCK on all V4/V6 ALE layers (weight 2).
//  2. Transport binaries -> BLOCK all V4/V6 outbound at weight 2, PERMIT outbound V4 ONLY to configured VPN endpoints at weight 6.
func (m *Manager) ApplyStaticBarriers(pol *core.PoolPolicy) error {
	if err := pol.Validate(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	engine, err := openStaticEngine()
	if err != nil {
		return err
	}
	defer fwpmEngineClose(engine)

	if err := fwpmTransactionBegin(engine, 0); err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_ = fwpmTransactionAbort(engine)
		}
	}()

	if err := ensureProviderAndSubLayer(engine); err != nil {
		return err
	}
	if err := deleteAllSNCFilters(engine); err != nil {
		return err
	}

	// Keep references alive until transaction commits.
	var keepAlive []any
	var blobsToFree []*FWP_BYTE_BLOB
	defer func() {
		for _, b := range blobsToFree {
			p := b
			fwpmFreeMemoryPtr(unsafe.Pointer(&p))
		}
	}()

	seenEndpoints := make(map[endpointKey]bool)

	for _, pool := range pol.AllVpnPools() {
		poolTag := strings.ToLower(pool.ID)

		// 1. Pool Apps -> BOOTTIME and PERSISTENT BLOCK (weight 2) on all 4 ALE layers.
		for _, appPath := range pool.Apps {
			appBlob, ok, err := fwpmGetOptionalAppId(appPath)
			if err != nil {
				return err
			}
			if !ok {
				continue
			}
			blobsToFree = append(blobsToFree, appBlob)

			cond := []FWPM_FILTER_CONDITION0{
				{
					FieldKey:  FWPM_CONDITION_ALE_APP_ID,
					MatchType: FWP_MATCH_EQUAL,
					ConditionValue: FWP_CONDITION_VALUE0{
						Type:  FWP_BYTE_BLOB_TYPE,
						Value: uintptr(unsafe.Pointer(appBlob)),
					},
				},
			}
			keepAlive = append(keepAlive, cond)

			for _, flag := range []uint32{FWPM_FILTER_FLAG_BOOTTIME, FWPM_FILTER_FLAG_PERSISTENT} {
				for idx, layer := range allALELayers() {
					key := deterministicGUID(fmt.Sprintf("p-blk|%s|%d|%d|%s", poolTag, flag, idx, strings.ToLower(appPath)))
					if err := addFilter(engine, key, flag, layer, FWP_ACTION_BLOCK, weightPool1Block, "SNC Pool Fail-Closed Block", cond); err != nil {
						return err
					}
				}
			}
		}

		// 2. Pool Windows Services -> BOOTTIME and PERSISTENT BLOCK (weight 2) via ALE_USER_ID Service SID.
		for _, svcName := range pool.Services {
			sdBytes, err := buildServiceMatchSD(svcName)
			if err != nil {
				return fmt.Errorf("service SID SD(%s): %w", svcName, err)
			}
			blob := &FWP_BYTE_BLOB{
				Size: uint32(len(sdBytes)),
				Data: &sdBytes[0],
			}
			cond := []FWPM_FILTER_CONDITION0{
				{
					FieldKey:  FWPM_CONDITION_ALE_USER_ID,
					MatchType: FWP_MATCH_EQUAL,
					ConditionValue: FWP_CONDITION_VALUE0{
						Type:  FWP_SECURITY_DESCRIPTOR_TYPE,
						Value: uintptr(unsafe.Pointer(blob)),
					},
				},
			}
			keepAlive = append(keepAlive, sdBytes, blob, cond)

			for _, flag := range []uint32{FWPM_FILTER_FLAG_BOOTTIME, FWPM_FILTER_FLAG_PERSISTENT} {
				for idx, layer := range allALELayers() {
					key := deterministicGUID(fmt.Sprintf("psvc-blk|%s|%d|%d|%s", poolTag, flag, idx, strings.ToLower(svcName)))
					if err := addFilter(engine, key, flag, layer, FWP_ACTION_BLOCK, weightPool1Block, "SNC Pool Service Fail-Closed Block", cond); err != nil {
						return err
					}
				}
			}
		}

		for _, ipStr := range pool.VpnServerIPs {
			ep := endpointKey{ip: strings.TrimSpace(ipStr), port: pool.VpnServerPort}
			seenEndpoints[ep] = true
		}
	}

	// 3. Transport binaries lock: BLOCK all outbound V4/V6 at weight 2; PERMIT outbound V4 ONLY to VPN endpoints at weight 6
	// (plus optional loopback relay / direct domain outbound permits when domain routing is enabled and not all pools are strict).
	allowLoopbackRelay := pol.HasActiveDomainRouting()
	allowDomainDirect := !pol.AllVpnPoolsStrict() && (pol.HasDomainDirectRules() || (pol.SystemWideDefault && len(pol.EffectiveDirectApps()) > 0))
	if err := lockTransportExe(engine, "xray", pol.XrayExePath, seenEndpoints, allowLoopbackRelay, allowDomainDirect, &keepAlive); err != nil {
		return err
	}
	if strings.TrimSpace(pol.SingBoxExePath) != "" {
		if err := lockTransportExe(engine, "singbox", pol.SingBoxExePath, seenEndpoints, allowLoopbackRelay, allowDomainDirect, &keepAlive); err != nil {
			return err
		}
	}

	// 4. Loopback permit for explicit PoolApps/Services and/or Strict Global Kill-Switch so Chromium/Electron IPC and local sockets stay functional while external traffic stays fail-closed.
	hasExplicitPoolEntries := false
	for _, pool := range pol.AllVpnPools() {
		if len(pool.Apps) > 0 || len(pool.Services) > 0 {
			hasExplicitPoolEntries = true
			break
		}
	}
	if hasExplicitPoolEntries || (pol.SystemWideDefault && pol.SystemWideStrictKillSwitch) {
		if err := applyLoopbackPermit(engine, &keepAlive); err != nil {
			return err
		}
	}

	// 5. System-wide IPv6 leak shield: block public IPv6 globally in BOOTTIME+PERSISTENT while keeping local/link-local V6.
	if pol.SystemWideDefault && pol.BlockIPv6ForPool {
		if err := applyGlobalIPv6LeakShield(engine, &keepAlive); err != nil {
			return err
		}
	}

	// 6. Optional strict system-wide IPv4 kill-switch: block all non-LAN outbound IPv4 unless flowing through
	// pool1 TUN (dynamic weight 5), transport VPN endpoints (weight 6), DHCP/Loopback/LAN (weight 4), or explicit DIRECT apps (weight 4).
	if pol.SystemWideDefault && pol.SystemWideStrictKillSwitch {
		if err := applyGlobalStrictKillSwitch(engine, pol, &keepAlive); err != nil {
			return err
		}
	}

	if err := fwpmTransactionCommit(engine); err != nil {
		return err
	}
	committed = true
	runtime.KeepAlive(keepAlive)
	return nil
}

func lockTransportExe(engine uintptr, tagPrefix, exePath string, endpoints map[endpointKey]bool, allowLoopbackRelay, allowDomainDirect bool, keepAlive *[]any) error {
	appBlob, err := fwpmGetAppIdFromFileName(exePath)
	if err != nil {
		return fmt.Errorf("FwpmGetAppIdFromFileName0(%s): %w", tagPrefix, err)
	}
	defer fwpmFreeMemoryPtr(unsafe.Pointer(&appBlob))

	baseCond := []FWPM_FILTER_CONDITION0{
		{
			FieldKey:  FWPM_CONDITION_ALE_APP_ID,
			MatchType: FWP_MATCH_EQUAL,
			ConditionValue: FWP_CONDITION_VALUE0{
				Type:  FWP_BYTE_BLOB_TYPE,
				Value: uintptr(unsafe.Pointer(appBlob)),
			},
		},
	}
	*keepAlive = append(*keepAlive, baseCond)

	for _, flag := range []uint32{FWPM_FILTER_FLAG_BOOTTIME, FWPM_FILTER_FLAG_PERSISTENT} {
		for idx, layer := range []windows.GUID{FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6} {
			key := deterministicGUID(fmt.Sprintf("%s-blk|%d|%d|%s", tagPrefix, flag, idx, strings.ToLower(exePath)))
			if err := addFilter(engine, key, flag, layer, FWP_ACTION_BLOCK, weightXrayBlock, "SNC Transport Default Outbound Block", baseCond); err != nil {
				return err
			}
		}
	}

	for ep := range endpoints {
		addr, ok := IPv4ToHostUint32(net.ParseIP(ep.ip))
		if !ok {
			return fmt.Errorf("invalid IPv4 VPN server IP %q", ep.ip)
		}
		addrMask := &FWP_V4_ADDR_AND_MASK{Addr: addr, Mask: 0xFFFFFFFF}
		*keepAlive = append(*keepAlive, addrMask)

		for _, proto := range []uint8{IPPROTO_TCP, IPPROTO_UDP} {
			permitCond := []FWPM_FILTER_CONDITION0{
				{
					FieldKey:  FWPM_CONDITION_ALE_APP_ID,
					MatchType: FWP_MATCH_EQUAL,
					ConditionValue: FWP_CONDITION_VALUE0{
						Type:  FWP_BYTE_BLOB_TYPE,
						Value: uintptr(unsafe.Pointer(appBlob)),
					},
				},
				{
					FieldKey:  FWPM_CONDITION_IP_REMOTE_ADDRESS,
					MatchType: FWP_MATCH_EQUAL,
					ConditionValue: FWP_CONDITION_VALUE0{
						Type:  FWP_V4_ADDR_MASK,
						Value: uintptr(unsafe.Pointer(addrMask)),
					},
				},
				{
					FieldKey:  FWPM_CONDITION_IP_REMOTE_PORT,
					MatchType: FWP_MATCH_EQUAL,
					ConditionValue: FWP_CONDITION_VALUE0{
						Type:  FWP_UINT16,
						Value: uintptr(ep.port),
					},
				},
				{
					FieldKey:  FWPM_CONDITION_IP_PROTOCOL,
					MatchType: FWP_MATCH_EQUAL,
					ConditionValue: FWP_CONDITION_VALUE0{
						Type:  FWP_UINT8,
						Value: uintptr(proto),
					},
				},
			}
			*keepAlive = append(*keepAlive, permitCond)

			key := deterministicGUID(fmt.Sprintf("%s-perm|%s|%d|%d", tagPrefix, ep.ip, ep.port, proto))
			if err := addFilter(engine, key, FWPM_FILTER_FLAG_PERSISTENT, FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWP_ACTION_PERMIT, weightXrayPermit, "SNC Transport VPN Endpoint Only", permitCond); err != nil {
				return err
			}
		}
	}

	if allowLoopbackRelay {
		loopMask := &FWP_V4_ADDR_AND_MASK{Addr: 0x7F000001, Mask: 0xFFFFFFFF}
		*keepAlive = append(*keepAlive, loopMask)
		for _, proto := range []uint8{IPPROTO_TCP, IPPROTO_UDP} {
			loopCond := []FWPM_FILTER_CONDITION0{
				{
					FieldKey:  FWPM_CONDITION_ALE_APP_ID,
					MatchType: FWP_MATCH_EQUAL,
					ConditionValue: FWP_CONDITION_VALUE0{
						Type:  FWP_BYTE_BLOB_TYPE,
						Value: uintptr(unsafe.Pointer(appBlob)),
					},
				},
				{
					FieldKey:  FWPM_CONDITION_IP_REMOTE_ADDRESS,
					MatchType: FWP_MATCH_EQUAL,
					ConditionValue: FWP_CONDITION_VALUE0{
						Type:  FWP_V4_ADDR_MASK,
						Value: uintptr(unsafe.Pointer(loopMask)),
					},
				},
				{
					FieldKey:  FWPM_CONDITION_IP_PROTOCOL,
					MatchType: FWP_MATCH_EQUAL,
					ConditionValue: FWP_CONDITION_VALUE0{
						Type:  FWP_UINT8,
						Value: uintptr(proto),
					},
				},
			}
			*keepAlive = append(*keepAlive, loopCond)
			key := deterministicGUID(fmt.Sprintf("%s-loop|%d|%s", tagPrefix, proto, strings.ToLower(exePath)))
			if err := addFilter(engine, key, FWPM_FILTER_FLAG_PERSISTENT, FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWP_ACTION_PERMIT, weightXrayPermit, "SNC Transport Pool Relay Loopback", loopCond); err != nil {
				return err
			}
		}
	}

	if allowDomainDirect {
		for _, proto := range []uint8{IPPROTO_TCP, IPPROTO_UDP} {
			dirCond := []FWPM_FILTER_CONDITION0{
				{
					FieldKey:  FWPM_CONDITION_ALE_APP_ID,
					MatchType: FWP_MATCH_EQUAL,
					ConditionValue: FWP_CONDITION_VALUE0{
						Type:  FWP_BYTE_BLOB_TYPE,
						Value: uintptr(unsafe.Pointer(appBlob)),
					},
				},
				{
					FieldKey:  FWPM_CONDITION_IP_PROTOCOL,
					MatchType: FWP_MATCH_EQUAL,
					ConditionValue: FWP_CONDITION_VALUE0{
						Type:  FWP_UINT8,
						Value: uintptr(proto),
					},
				},
			}
			*keepAlive = append(*keepAlive, dirCond)
			key := deterministicGUID(fmt.Sprintf("%s-domdir|%d|%s", tagPrefix, proto, strings.ToLower(exePath)))
			if err := addFilter(engine, key, FWPM_FILTER_FLAG_PERSISTENT, FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWP_ACTION_PERMIT, weightXrayPermit, "SNC Transport Domain Direct Outbound", dirCond); err != nil {
				return err
			}
		}
	}
	return nil
}

// ActivateTunnelPermits atomically installs dynamic TUN-LUID filters for primary Pool 1.
func (m *Manager) ActivateTunnelPermits(pol *core.PoolPolicy, tunLUID uint64) error {
	if err := pol.Validate(); err != nil {
		return err
	}
	return m.ActivatePoolTunnelPermits(pol.AllVpnPools()[0], tunLUID)
}

// ActivatePoolTunnelPermits atomically installs dynamic TUN-LUID filters once a pool's Wintun is UP:
//  1. Weight 8 BLOCK on tunLUID (blocks Direct Pool AND all other VPN pools from touching this TUN).
//  2. Weight 12 PERMIT ONLY for this pool's apps & services when IP_LOCAL_INTERFACE == tunLUID.
//
// Held on a per-pool FWPM_SESSION_FLAG_DYNAMIC handle so BFE auto-revokes on crash or pool stop.
func (m *Manager) ActivatePoolTunnelPermits(pool core.VpnPoolSpec, tunLUID uint64) error {
	poolID := strings.ToLower(strings.TrimSpace(pool.ID))
	if poolID == "" {
		return fmt.Errorf("pool ID must not be empty")
	}
	if tunLUID == 0 {
		return fmt.Errorf("invalid tunLUID 0")
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	if prev, ok := m.poolEngines[poolID]; ok && prev != 0 {
		_ = fwpmEngineClose(prev)
		delete(m.poolEngines, poolID)
	}

	staticEngine, err := openStaticEngine()
	if err != nil {
		return err
	}
	if err := ensureProviderAndSubLayer(staticEngine); err != nil {
		_ = fwpmEngineClose(staticEngine)
		return err
	}
	_ = fwpmEngineClose(staticEngine)

	engine, err := openDynamicEngine()
	if err != nil {
		return err
	}

	if err := fwpmTransactionBegin(engine, 0); err != nil {
		_ = fwpmEngineClose(engine)
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_ = fwpmTransactionAbort(engine)
			_ = fwpmEngineClose(engine)
		}
	}()

	luidVal := tunLUID
	var keepAlive []any
	keepAlive = append(keepAlive, &luidVal)

	var blobsToFree []*FWP_BYTE_BLOB
	defer func() {
		for _, b := range blobsToFree {
			p := b
			fwpmFreeMemoryPtr(unsafe.Pointer(&p))
		}
	}()

	var tunLocalMask *FWP_V4_ADDR_AND_MASK
	if lip, lErr := pool.Tun.LocalIP(); lErr == nil {
		if ipU32, ok := IPv4ToHostUint32(net.ParseIP(lip)); ok {
			tunLocalMask = &FWP_V4_ADDR_AND_MASK{Addr: ipU32, Mask: 0xFFFFFFFF}
			keepAlive = append(keepAlive, tunLocalMask)
		}
	}

	// Block Direct Pool and other VPN pools from accessing this TUN interface at weight 8.
	tunOnlyCond := []FWPM_FILTER_CONDITION0{
		{
			FieldKey:  FWPM_CONDITION_IP_LOCAL_INTERFACE,
			MatchType: FWP_MATCH_EQUAL,
			ConditionValue: FWP_CONDITION_VALUE0{
				Type:  FWP_UINT64,
				Value: uintptr(unsafe.Pointer(&luidVal)),
			},
		},
	}
	keepAlive = append(keepAlive, tunOnlyCond)
	for idx, layer := range allV4ALELayers() {
		key := deterministicGUID(fmt.Sprintf("p-tun-blk|%s|%d|%d", poolID, idx, tunLUID))
		if _, err := addFilterReturnID(engine, key, FWPM_FILTER_FLAG_NONE, layer, FWP_ACTION_BLOCK, weightPool2Tun, "SNC Block Non-Owner on TUN", tunOnlyCond); err != nil {
			return err
		}
	}

	// Owner pool apps: PERMIT ONLY on tunLUID (and companion tunLocalIP/32) at weight 12 (> weight 8 and weight 2).
	for _, appPath := range pool.Apps {
		appBlob, ok, err := fwpmGetOptionalAppId(appPath)
		if err != nil {
			return err
		}
		if !ok {
			continue
		}
		blobsToFree = append(blobsToFree, appBlob)

		cond := []FWPM_FILTER_CONDITION0{
			{
				FieldKey:  FWPM_CONDITION_ALE_APP_ID,
				MatchType: FWP_MATCH_EQUAL,
				ConditionValue: FWP_CONDITION_VALUE0{
					Type:  FWP_BYTE_BLOB_TYPE,
					Value: uintptr(unsafe.Pointer(appBlob)),
				},
			},
			{
				FieldKey:  FWPM_CONDITION_IP_LOCAL_INTERFACE,
				MatchType: FWP_MATCH_EQUAL,
				ConditionValue: FWP_CONDITION_VALUE0{
					Type:  FWP_UINT64,
					Value: uintptr(unsafe.Pointer(&luidVal)),
				},
			},
		}
		keepAlive = append(keepAlive, cond)
		for idx, layer := range allV4ALELayers() {
			key := deterministicGUID(fmt.Sprintf("p-tun-perm|%s|%d|%d|%s", poolID, idx, tunLUID, strings.ToLower(appPath)))
			if _, err := addFilterReturnID(engine, key, FWPM_FILTER_FLAG_NONE, layer, FWP_ACTION_PERMIT, weightPool1Tun, "SNC Pool Permit on Own TUN Only", cond); err != nil {
				return err
			}
		}
		if tunLocalMask != nil {
			ipCond := []FWPM_FILTER_CONDITION0{
				{
					FieldKey:  FWPM_CONDITION_ALE_APP_ID,
					MatchType: FWP_MATCH_EQUAL,
					ConditionValue: FWP_CONDITION_VALUE0{
						Type:  FWP_BYTE_BLOB_TYPE,
						Value: uintptr(unsafe.Pointer(appBlob)),
					},
				},
				{
					FieldKey:  FWPM_CONDITION_IP_LOCAL_ADDRESS,
					MatchType: FWP_MATCH_EQUAL,
					ConditionValue: FWP_CONDITION_VALUE0{
						Type:  FWP_V4_ADDR_MASK,
						Value: uintptr(unsafe.Pointer(tunLocalMask)),
					},
				},
			}
			keepAlive = append(keepAlive, ipCond)
			for idx, layer := range allV4ALELayers() {
				key := deterministicGUID(fmt.Sprintf("p-tunip-perm|%s|%d|%d|%s", poolID, idx, tunLUID, strings.ToLower(appPath)))
				if _, err := addFilterReturnID(engine, key, FWPM_FILTER_FLAG_NONE, layer, FWP_ACTION_PERMIT, weightPool1Tun, "SNC Pool Permit on Own TUN IP", ipCond); err != nil {
					return err
				}
			}
		}
	}

	// Owner pool services: PERMIT ONLY on tunLUID (and companion tunLocalIP/32) at weight 12.
	for _, svcName := range pool.Services {
		sdBytes, err := buildServiceMatchSD(svcName)
		if err != nil {
			return fmt.Errorf("service SID SD(%s): %w", svcName, err)
		}
		blob := &FWP_BYTE_BLOB{
			Size: uint32(len(sdBytes)),
			Data: &sdBytes[0],
		}
		cond := []FWPM_FILTER_CONDITION0{
			{
				FieldKey:  FWPM_CONDITION_ALE_USER_ID,
				MatchType: FWP_MATCH_EQUAL,
				ConditionValue: FWP_CONDITION_VALUE0{
					Type:  FWP_SECURITY_DESCRIPTOR_TYPE,
					Value: uintptr(unsafe.Pointer(blob)),
				},
			},
			{
				FieldKey:  FWPM_CONDITION_IP_LOCAL_INTERFACE,
				MatchType: FWP_MATCH_EQUAL,
				ConditionValue: FWP_CONDITION_VALUE0{
					Type:  FWP_UINT64,
					Value: uintptr(unsafe.Pointer(&luidVal)),
				},
			},
		}
		keepAlive = append(keepAlive, sdBytes, blob, cond)
		for idx, layer := range allV4ALELayers() {
			key := deterministicGUID(fmt.Sprintf("psvc-tun-perm|%s|%d|%d|%s", poolID, idx, tunLUID, strings.ToLower(svcName)))
			if _, err := addFilterReturnID(engine, key, FWPM_FILTER_FLAG_NONE, layer, FWP_ACTION_PERMIT, weightPool1Tun, "SNC Pool Service Permit on Own TUN Only", cond); err != nil {
				return err
			}
		}
		if tunLocalMask != nil {
			ipCond := []FWPM_FILTER_CONDITION0{
				{
					FieldKey:  FWPM_CONDITION_ALE_USER_ID,
					MatchType: FWP_MATCH_EQUAL,
					ConditionValue: FWP_CONDITION_VALUE0{
						Type:  FWP_SECURITY_DESCRIPTOR_TYPE,
						Value: uintptr(unsafe.Pointer(blob)),
					},
				},
				{
					FieldKey:  FWPM_CONDITION_IP_LOCAL_ADDRESS,
					MatchType: FWP_MATCH_EQUAL,
					ConditionValue: FWP_CONDITION_VALUE0{
						Type:  FWP_V4_ADDR_MASK,
						Value: uintptr(unsafe.Pointer(tunLocalMask)),
					},
				},
			}
			keepAlive = append(keepAlive, ipCond)
			for idx, layer := range allV4ALELayers() {
				key := deterministicGUID(fmt.Sprintf("psvc-tunip-perm|%s|%d|%d|%s", poolID, idx, tunLUID, strings.ToLower(svcName)))
				if _, err := addFilterReturnID(engine, key, FWPM_FILTER_FLAG_NONE, layer, FWP_ACTION_PERMIT, weightPool1Tun, "SNC Pool Service Permit on Own TUN IP", ipCond); err != nil {
					return err
				}
			}
		}
	}

	// Service liveness probe permit: allow snc-service.exe -> 1.1.1.1/32 on this pool's TUN at weight 12
	// so tunnel health probing works in Selective Mode without relaxing non-owner app isolation.
	if svcExe, sErr := os.Executable(); sErr == nil && strings.EqualFold(filepath.Base(svcExe), "snc-service.exe") {
		if svcBlob, bErr := fwpmGetAppIdFromFileName(svcExe); bErr == nil {
			blobsToFree = append(blobsToFree, svcBlob)
			if dnsAddrU32, okDNS := IPv4ToHostUint32(net.ParseIP("1.1.1.1")); okDNS {
				dnsMask := &FWP_V4_ADDR_AND_MASK{Addr: dnsAddrU32, Mask: 0xFFFFFFFF}
				probeCond := []FWPM_FILTER_CONDITION0{
					{
						FieldKey:  FWPM_CONDITION_ALE_APP_ID,
						MatchType: FWP_MATCH_EQUAL,
						ConditionValue: FWP_CONDITION_VALUE0{
							Type:  FWP_BYTE_BLOB_TYPE,
							Value: uintptr(unsafe.Pointer(svcBlob)),
						},
					},
					{
						FieldKey:  FWPM_CONDITION_IP_LOCAL_INTERFACE,
						MatchType: FWP_MATCH_EQUAL,
						ConditionValue: FWP_CONDITION_VALUE0{
							Type:  FWP_UINT64,
							Value: uintptr(unsafe.Pointer(&luidVal)),
						},
					},
					{
						FieldKey:  FWPM_CONDITION_IP_REMOTE_ADDRESS,
						MatchType: FWP_MATCH_EQUAL,
						ConditionValue: FWP_CONDITION_VALUE0{
							Type:  FWP_V4_ADDR_MASK,
							Value: uintptr(unsafe.Pointer(dnsMask)),
						},
					},
				}
				keepAlive = append(keepAlive, dnsMask, probeCond)
				key := deterministicGUID(fmt.Sprintf("psvc-probe-perm|%s|%d", poolID, tunLUID))
				if _, err := addFilterReturnID(engine, key, FWPM_FILTER_FLAG_NONE, FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWP_ACTION_PERMIT, weightPool1Tun, "SNC Service TUN Liveness Probe Permit", probeCond); err != nil {
					return err
				}
			}
		}
	}

	if err := fwpmTransactionCommit(engine); err != nil {
		return err
	}
	committed = true
	m.poolEngines[poolID] = engine
	m.poolLUIDs[poolID] = tunLUID
	runtime.KeepAlive(keepAlive)
	return nil
}

// ActivateSystemWidePool1Permits configures dynamic WFP filters for primary pool1 when
// SystemWideDefault is enabled (all Windows processes default into SNC-Pool1-TUN):
//   - Does NOT install a blanket weight-8 block on tunLUID (allowing normal OS & user apps into VPN).
//   - Installs weight-8 BLOCK on tunLUID for Pool2Apps (DIRECT), ExtraPools (pool2..pool4) apps/services,
//     and transport binaries (xray.exe / snc-singbox.exe) to guarantee zero cross-pool leaks and zero routing loops.
//   - Installs weight-12 PERMIT on tunLUID for any explicitly listed Pool1Apps / Pool1Services.
func (m *Manager) ActivateSystemWidePool1Permits(pol *core.PoolPolicy, tunLUID uint64) error {
	if err := pol.Validate(); err != nil {
		return err
	}
	if tunLUID == 0 {
		return fmt.Errorf("invalid tunLUID 0")
	}
	poolID := "pool1"

	m.mu.Lock()
	defer m.mu.Unlock()

	if prev, ok := m.poolEngines[poolID]; ok && prev != 0 {
		_ = fwpmEngineClose(prev)
		delete(m.poolEngines, poolID)
	}

	staticEngine, err := openStaticEngine()
	if err != nil {
		return err
	}
	if err := ensureProviderAndSubLayer(staticEngine); err != nil {
		_ = fwpmEngineClose(staticEngine)
		return err
	}
	_ = fwpmEngineClose(staticEngine)

	engine, err := openDynamicEngine()
	if err != nil {
		return err
	}
	if err := fwpmTransactionBegin(engine, 0); err != nil {
		_ = fwpmEngineClose(engine)
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_ = fwpmTransactionAbort(engine)
			_ = fwpmEngineClose(engine)
		}
	}()

	luidVal := tunLUID
	var keepAlive []any
	keepAlive = append(keepAlive, &luidVal)

	var blobsToFree []*FWP_BYTE_BLOB
	defer func() {
		for _, b := range blobsToFree {
			p := b
			fwpmFreeMemoryPtr(unsafe.Pointer(&p))
		}
	}()

	var tunLocalMask *FWP_V4_ADDR_AND_MASK
	if lip, lErr := pol.Tun.LocalIP(); lErr == nil {
		if ipU32, ok := IPv4ToHostUint32(net.ParseIP(lip)); ok {
			tunLocalMask = &FWP_V4_ADDR_AND_MASK{Addr: ipU32, Mask: 0xFFFFFFFF}
			keepAlive = append(keepAlive, tunLocalMask)
		}
	}

	addAppOnTun := func(tagPrefix, appPath, filterName string, action uint32, weight uint8, required bool) error {
		trimmed := strings.TrimSpace(appPath)
		if trimmed == "" {
			return nil
		}
		var appBlob *FWP_BYTE_BLOB
		var err error
		if required {
			appBlob, err = fwpmGetAppIdFromFileName(trimmed)
			if err != nil {
				return fmt.Errorf("FwpmGetAppIdFromFileName0(%s): %w", trimmed, err)
			}
		} else {
			var ok bool
			appBlob, ok, err = fwpmGetOptionalAppId(trimmed)
			if err != nil {
				return err
			}
			if !ok {
				return nil
			}
		}
		blobsToFree = append(blobsToFree, appBlob)
		cond := []FWPM_FILTER_CONDITION0{
			{
				FieldKey:  FWPM_CONDITION_ALE_APP_ID,
				MatchType: FWP_MATCH_EQUAL,
				ConditionValue: FWP_CONDITION_VALUE0{
					Type:  FWP_BYTE_BLOB_TYPE,
					Value: uintptr(unsafe.Pointer(appBlob)),
				},
			},
			{
				FieldKey:  FWPM_CONDITION_IP_LOCAL_INTERFACE,
				MatchType: FWP_MATCH_EQUAL,
				ConditionValue: FWP_CONDITION_VALUE0{
					Type:  FWP_UINT64,
					Value: uintptr(unsafe.Pointer(&luidVal)),
				},
			},
		}
		keepAlive = append(keepAlive, cond)
		for idx, layer := range allV4ALELayers() {
			key := deterministicGUID(fmt.Sprintf("%s|%d|%d|%s", tagPrefix, idx, tunLUID, strings.ToLower(trimmed)))
			if _, err := addFilterReturnID(engine, key, FWPM_FILTER_FLAG_NONE, layer, action, weight, filterName, cond); err != nil {
				return err
			}
		}
		if action == FWP_ACTION_PERMIT && tunLocalMask != nil {
			ipCond := []FWPM_FILTER_CONDITION0{
				{
					FieldKey:  FWPM_CONDITION_ALE_APP_ID,
					MatchType: FWP_MATCH_EQUAL,
					ConditionValue: FWP_CONDITION_VALUE0{
						Type:  FWP_BYTE_BLOB_TYPE,
						Value: uintptr(unsafe.Pointer(appBlob)),
					},
				},
				{
					FieldKey:  FWPM_CONDITION_IP_LOCAL_ADDRESS,
					MatchType: FWP_MATCH_EQUAL,
					ConditionValue: FWP_CONDITION_VALUE0{
						Type:  FWP_V4_ADDR_MASK,
						Value: uintptr(unsafe.Pointer(tunLocalMask)),
					},
				},
			}
			keepAlive = append(keepAlive, ipCond)
			for idx, layer := range allV4ALELayers() {
				key := deterministicGUID(fmt.Sprintf("%s-ip|%d|%d|%s", tagPrefix, idx, tunLUID, strings.ToLower(trimmed)))
				if _, err := addFilterReturnID(engine, key, FWPM_FILTER_FLAG_NONE, layer, action, weight, filterName+" (TUN IP)", ipCond); err != nil {
					return err
				}
			}
		}
		return nil
	}

	addServiceOnTun := func(tagPrefix, svcName, filterName string, action uint32, weight uint8) error {
		sdBytes, err := buildServiceMatchSD(svcName)
		if err != nil {
			return fmt.Errorf("service SID SD(%s): %w", svcName, err)
		}
		blob := &FWP_BYTE_BLOB{
			Size: uint32(len(sdBytes)),
			Data: &sdBytes[0],
		}
		cond := []FWPM_FILTER_CONDITION0{
			{
				FieldKey:  FWPM_CONDITION_ALE_USER_ID,
				MatchType: FWP_MATCH_EQUAL,
				ConditionValue: FWP_CONDITION_VALUE0{
					Type:  FWP_SECURITY_DESCRIPTOR_TYPE,
					Value: uintptr(unsafe.Pointer(blob)),
				},
			},
			{
				FieldKey:  FWPM_CONDITION_IP_LOCAL_INTERFACE,
				MatchType: FWP_MATCH_EQUAL,
				ConditionValue: FWP_CONDITION_VALUE0{
					Type:  FWP_UINT64,
					Value: uintptr(unsafe.Pointer(&luidVal)),
				},
			},
		}
		keepAlive = append(keepAlive, sdBytes, blob, cond)
		for idx, layer := range allV4ALELayers() {
			key := deterministicGUID(fmt.Sprintf("%s|%d|%d|%s", tagPrefix, idx, tunLUID, strings.ToLower(svcName)))
			if _, err := addFilterReturnID(engine, key, FWPM_FILTER_FLAG_NONE, layer, action, weight, filterName, cond); err != nil {
				return err
			}
		}
		if action == FWP_ACTION_PERMIT && tunLocalMask != nil {
			ipCond := []FWPM_FILTER_CONDITION0{
				{
					FieldKey:  FWPM_CONDITION_ALE_USER_ID,
					MatchType: FWP_MATCH_EQUAL,
					ConditionValue: FWP_CONDITION_VALUE0{
						Type:  FWP_SECURITY_DESCRIPTOR_TYPE,
						Value: uintptr(unsafe.Pointer(blob)),
					},
				},
				{
					FieldKey:  FWPM_CONDITION_IP_LOCAL_ADDRESS,
					MatchType: FWP_MATCH_EQUAL,
					ConditionValue: FWP_CONDITION_VALUE0{
						Type:  FWP_V4_ADDR_MASK,
						Value: uintptr(unsafe.Pointer(tunLocalMask)),
					},
				},
			}
			keepAlive = append(keepAlive, ipCond)
			for idx, layer := range allV4ALELayers() {
				key := deterministicGUID(fmt.Sprintf("%s-ip|%d|%d|%s", tagPrefix, idx, tunLUID, strings.ToLower(svcName)))
				if _, err := addFilterReturnID(engine, key, FWPM_FILTER_FLAG_NONE, layer, action, weight, filterName+" (TUN IP)", ipCond); err != nil {
					return err
				}
			}
		}
		return nil
	}

	// 0. If Strict Kill-Switch is enabled in system-wide mode, allow normal OS/app IPv4 traffic ONLY on pool1 TUN (weight 5 > weight 1 global block)
	// using both IP_LOCAL_INTERFACE == tunLUID and companion IP_LOCAL_ADDRESS == tunLocalIP/32.
	// Direct/ExtraPool/Transport apps remain blocked on pool1 TUN at weight 8.
	if pol.SystemWideStrictKillSwitch {
		tunOnlyCond := []FWPM_FILTER_CONDITION0{
			{
				FieldKey:  FWPM_CONDITION_IP_LOCAL_INTERFACE,
				MatchType: FWP_MATCH_EQUAL,
				ConditionValue: FWP_CONDITION_VALUE0{
					Type:  FWP_UINT64,
					Value: uintptr(unsafe.Pointer(&luidVal)),
				},
			},
		}
		keepAlive = append(keepAlive, tunOnlyCond)
		for idx, layer := range allV4ALELayers() {
			key := deterministicGUID(fmt.Sprintf("sw-ks-tun|%d|%d", idx, tunLUID))
			if _, err := addFilterReturnID(engine, key, FWPM_FILTER_FLAG_NONE, layer, FWP_ACTION_PERMIT, weightSystemWideTun, "SNC Strict KillSwitch Permit Pool1 TUN", tunOnlyCond); err != nil {
				return err
			}
		}
		if tunLocalMask != nil {
			tunIPCond := []FWPM_FILTER_CONDITION0{
				{
					FieldKey:  FWPM_CONDITION_IP_LOCAL_ADDRESS,
					MatchType: FWP_MATCH_EQUAL,
					ConditionValue: FWP_CONDITION_VALUE0{
						Type:  FWP_V4_ADDR_MASK,
						Value: uintptr(unsafe.Pointer(tunLocalMask)),
					},
				},
			}
			keepAlive = append(keepAlive, tunIPCond)
			for idx, layer := range allV4ALELayers() {
				key := deterministicGUID(fmt.Sprintf("sw-ks-tunip|%d|%d", idx, tunLUID))
				if _, err := addFilterReturnID(engine, key, FWPM_FILTER_FLAG_NONE, layer, FWP_ACTION_PERMIT, weightSystemWideTun, "SNC Strict KillSwitch Permit Pool1 TUN IP", tunIPCond); err != nil {
					return err
				}
			}
		}
	}

	// 1. Block transport binaries on pool1 TUN to guarantee zero kernel routing loops.
	if err := addAppOnTun("sw-blk-xray", pol.XrayExePath, "SNC Anti-Loop Block Transport on Pool1 TUN", FWP_ACTION_BLOCK, weightPool2Tun, true); err != nil {
		return err
	}
	if strings.TrimSpace(pol.SingBoxExePath) != "" {
		if err := addAppOnTun("sw-blk-sb", pol.SingBoxExePath, "SNC Anti-Loop Block SingBox on Pool1 TUN", FWP_ACTION_BLOCK, weightPool2Tun, true); err != nil {
			return err
		}
	}

	// 2. Block explicit DIRECT apps and dynamically discovered preset DIRECT helpers from touching pool1 TUN.
	for _, appPath := range pol.EffectiveDirectApps() {
		if err := addAppOnTun("sw-blk-dir", appPath, "SNC Block Direct App on Pool1 TUN", FWP_ACTION_BLOCK, weightPool2Tun, false); err != nil {
			return err
		}
	}
	for _, appPath := range m.dynDirectPaths {
		if err := addAppOnTun("sw-dyn-dir-blk", appPath, "SNC Dynamic Direct App Block on Pool1 TUN", FWP_ACTION_BLOCK, weightPool2Tun, false); err != nil {
			return err
		}
	}

	// 3. Block extra VPN pool (pool2..pool4) apps & services from touching pool1 TUN.
	for _, ep := range pol.ExtraPools {
		for _, appPath := range ep.Apps {
			if err := addAppOnTun("sw-blk-ext-"+strings.ToLower(ep.ID), appPath, "SNC Block Extra Pool App on Pool1 TUN", FWP_ACTION_BLOCK, weightPool2Tun, false); err != nil {
				return err
			}
		}
		for _, svcName := range ep.Services {
			if err := addServiceOnTun("sw-blk-extsvc-"+strings.ToLower(ep.ID), svcName, "SNC Block Extra Pool Service on Pool1 TUN", FWP_ACTION_BLOCK, weightPool2Tun); err != nil {
				return err
			}
		}
	}

	// 4. Permit any explicitly listed Pool1Apps / Pool1Services on pool1 TUN at weight 12 (> weight 2 static block).
	for _, appPath := range pol.Pool1Apps {
		if err := addAppOnTun("p-tun-perm|pool1", appPath, "SNC Pool1 Permit on Own TUN", FWP_ACTION_PERMIT, weightPool1Tun, false); err != nil {
			return err
		}
	}
	for _, svcName := range pol.Pool1Services {
		if err := addServiceOnTun("psvc-tun-perm|pool1", svcName, "SNC Pool1 Service Permit on Own TUN", FWP_ACTION_PERMIT, weightPool1Tun); err != nil {
			return err
		}
	}

	if err := fwpmTransactionCommit(engine); err != nil {
		return err
	}
	committed = true
	m.poolEngines[poolID] = engine
	m.poolLUIDs[poolID] = tunLUID
	runtime.KeepAlive(keepAlive)
	return nil
}

// AddDynamicAppToPool dynamically adds WFP TUN-LUID rules for a newly discovered executable
// (e.g., freshly installed or portable Russian White List app) into the already-open dynamic
// WFP session without restarting tunnels or disturbing active connections.
func (m *Manager) AddDynamicAppToPool(pol *core.PoolPolicy, targetPoolID, appPath string) error {
	if m == nil || pol == nil {
		return nil
	}
	trimmed := strings.TrimSpace(appPath)
	if trimmed == "" {
		return nil
	}
	target := strings.ToLower(strings.TrimSpace(targetPoolID))
	if target == "" {
		target = "direct"
	}
	dedupeKey := target + "|" + strings.ToLower(trimmed)

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.dynApps[dedupeKey] {
		return nil
	}

	addOnPoolEngine := func(poolKey, tagPrefix, filterName string, action uint32, weight uint8) (bool, error) {
		eng := m.poolEngines[poolKey]
		luid := m.poolLUIDs[poolKey]
		if eng == 0 || luid == 0 {
			return false, nil
		}
		appBlob, ok, err := fwpmGetOptionalAppId(trimmed)
		if err != nil {
			return false, err
		}
		if !ok {
			return false, nil
		}
		defer fwpmFreeMemoryPtr(unsafe.Pointer(&appBlob))

		if err := fwpmTransactionBegin(eng, 0); err != nil {
			return false, err
		}
		committed := false
		defer func() {
			if !committed {
				_ = fwpmTransactionAbort(eng)
			}
		}()

		luidVal := luid
		cond := []FWPM_FILTER_CONDITION0{
			{
				FieldKey:  FWPM_CONDITION_ALE_APP_ID,
				MatchType: FWP_MATCH_EQUAL,
				ConditionValue: FWP_CONDITION_VALUE0{
					Type:  FWP_BYTE_BLOB_TYPE,
					Value: uintptr(unsafe.Pointer(appBlob)),
				},
			},
			{
				FieldKey:  FWPM_CONDITION_IP_LOCAL_INTERFACE,
				MatchType: FWP_MATCH_EQUAL,
				ConditionValue: FWP_CONDITION_VALUE0{
					Type:  FWP_UINT64,
					Value: uintptr(unsafe.Pointer(&luidVal)),
				},
			},
		}
		for idx, layer := range allV4ALELayers() {
			key := deterministicGUID(fmt.Sprintf("%s|%s|%d|%d|%s", tagPrefix, poolKey, idx, luid, strings.ToLower(trimmed)))
			if _, err := addFilterReturnID(eng, key, FWPM_FILTER_FLAG_NONE, layer, action, weight, filterName, cond); err != nil {
				return false, err
			}
		}
		if err := fwpmTransactionCommit(eng); err != nil {
			return false, err
		}
		committed = true
		runtime.KeepAlive(cond)
		runtime.KeepAlive(&luidVal)
		return true, nil
	}

	appliedAny := false
	if target == "direct" {
		normPath := strings.ToLower(trimmed)
		if m.dynDirectPaths == nil {
			m.dynDirectPaths = make(map[string]string)
		}
		if m.dynDirectKillPermits == nil {
			m.dynDirectKillPermits = make(map[string]bool)
		}
		m.dynDirectPaths[normPath] = trimmed
		// Install persistent-for-service-lifetime Connect V4 Kill-Switch permit in a dedicated
		// dynamic session so it never disappears when pool1 TUN restarts on sleep/resume.
		if pol.SystemWideStrictKillSwitch && !m.dynDirectKillPermits[normPath] {
			if m.directDynEngine == 0 {
				eng, err := openDynamicEngine()
				if err != nil {
					return err
				}
				m.directDynEngine = eng
			}
			if err := addDynamicDirectAppPermitOnConnectV4(m.directDynEngine, trimmed); err != nil {
				return err
			}
			m.dynDirectKillPermits[normPath] = true
			appliedAny = true
		}
		if pol.SystemWideDefault {
			applied, err := addOnPoolEngine("pool1", "sw-dyn-dir", "SNC Dynamic Direct App Block on Pool1 TUN", FWP_ACTION_BLOCK, weightPool2Tun)
			if err != nil {
				return err
			}
			if applied {
				appliedAny = true
			}
		}
	} else {
		applied, err := addOnPoolEngine(target, "dyn-pool-perm", "SNC Dynamic Pool Permit on Own TUN", FWP_ACTION_PERMIT, weightPool1Tun)
		if err != nil {
			return err
		}
		if applied {
			appliedAny = true
		}
		if target != "pool1" && pol.SystemWideDefault {
			appliedBlk, err := addOnPoolEngine("pool1", "sw-dyn-ext", "SNC Dynamic Extra Pool Block on Pool1 TUN", FWP_ACTION_BLOCK, weightPool2Tun)
			if err != nil {
				return err
			}
			if appliedBlk {
				appliedAny = true
			}
		}
	}

	if appliedAny || (target == "direct" && !pol.SystemWideDefault) {
		m.dynApps[dedupeKey] = true
	}
	return nil
}

// RevokePoolTunnelPermits closes the dynamic TUN session for poolID,
// immediately restoring strict weight-2 fail-closed block for that pool only.
func (m *Manager) RevokePoolTunnelPermits(poolID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := strings.ToLower(strings.TrimSpace(poolID))
	eng, ok := m.poolEngines[key]
	delete(m.poolLUIDs, key)
	if key == "pool1" {
		m.dynApps = make(map[string]bool)
	}
	if !ok || eng == 0 {
		delete(m.poolEngines, key)
		return nil
	}
	err := fwpmEngineClose(eng)
	delete(m.poolEngines, key)
	return err
}

// RevokeTunnelPermits closes all dynamic TUN sessions across all pools.
func (m *Manager) RevokeTunnelPermits() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	var firstErr error
	for id, eng := range m.poolEngines {
		if eng != 0 {
			if err := fwpmEngineClose(eng); err != nil && firstErr == nil {
				firstErr = err
			}
		}
		delete(m.poolEngines, id)
		delete(m.poolLUIDs, id)
	}
	m.dynApps = make(map[string]bool)
	return firstErr
}

// CloseDynamicDirectSession closes the service-lifetime dynamic session holding Kill-Switch
// Connect V4 permits for dynamically matched Russian White List executables/helpers.
func (m *Manager) CloseDynamicDirectSession() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	eng := m.directDynEngine
	m.directDynEngine = 0
	m.dynDirectPaths = make(map[string]string)
	m.dynDirectKillPermits = make(map[string]bool)
	if eng == 0 {
		return nil
	}
	return fwpmEngineClose(eng)
}

// VerifyBarriers reads back SNC-owned provider, sublayer, and filter counts from BFE.
func (m *Manager) VerifyBarriers() (*BarrierStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	engine, err := openStaticEngine()
	if err != nil {
		return nil, err
	}
	defer fwpmEngineClose(engine)

	provOk, err := fwpmProviderExists(engine, &SNCProviderKey)
	if err != nil {
		return nil, err
	}
	subOk, err := fwpmSubLayerExists(engine, &SNCSubLayerKey)
	if err != nil {
		return nil, err
	}

	status := &BarrierStatus{
		ProviderPresent: provOk,
		SubLayerPresent: subOk,
	}

	filters, err := enumerateSNCFilters(engine)
	if err != nil {
		return nil, err
	}
	for _, f := range filters {
		status.TotalSNCFilters++
		switch {
		case f.Flags&FWPM_FILTER_FLAG_BOOTTIME != 0:
			status.BootTimeFilters++
		case f.Flags&FWPM_FILTER_FLAG_PERSISTENT != 0:
			status.PersistentFilters++
		default:
			status.TunnelFilters++
		}
	}
	return status, nil
}

// ClearAll removes ONLY SNC-owned filters, sublayer, and provider.
func (m *Manager) ClearAll() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	engine, err := openStaticEngine()
	if err != nil {
		return err
	}
	defer fwpmEngineClose(engine)

	if err := fwpmTransactionBegin(engine, 0); err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_ = fwpmTransactionAbort(engine)
		}
	}()

	if err := deleteAllSNCFilters(engine); err != nil {
		return err
	}
	if err := fwpmSubLayerDeleteByKey(engine, &SNCSubLayerKey); err != nil {
		return err
	}
	if err := fwpmProviderDeleteByKey(engine, &SNCProviderKey); err != nil {
		return err
	}
	if err := fwpmTransactionCommit(engine); err != nil {
		return err
	}
	committed = true
	for id, dynEng := range m.poolEngines {
		if dynEng != 0 {
			_ = fwpmEngineClose(dynEng)
		}
		delete(m.poolEngines, id)
	}
	if m.directDynEngine != 0 {
		_ = fwpmEngineClose(m.directDynEngine)
		m.directDynEngine = 0
	}
	m.dynDirectPaths = make(map[string]string)
	m.dynDirectKillPermits = make(map[string]bool)
	m.dynApps = make(map[string]bool)
	return nil
}

func openStaticEngine() (uintptr, error) {
	namePtr, _ := windows.UTF16PtrFromString("SNC WFP Barrier Session")
	session := &FWPM_SESSION0{
		DisplayData: FWPM_DISPLAY_DATA0{Name: namePtr},
	}
	h, err := fwpmEngineOpen(session)
	runtime.KeepAlive(namePtr)
	return h, err
}

func openDynamicEngine() (uintptr, error) {
	namePtr, _ := windows.UTF16PtrFromString("SNC WFP Dynamic TUN Session")
	session := &FWPM_SESSION0{
		DisplayData: FWPM_DISPLAY_DATA0{Name: namePtr},
		Flags:       FWPM_SESSION_FLAG_DYNAMIC,
	}
	h, err := fwpmEngineOpen(session)
	runtime.KeepAlive(namePtr)
	return h, err
}

func ensureProviderAndSubLayer(engine uintptr) error {
	provName, _ := windows.UTF16PtrFromString("Secure Network Controller")
	provDesc, _ := windows.UTF16PtrFromString("SNC Pool1 Fail-Closed Kernel Barrier")
	prov := FWPM_PROVIDER0{
		ProviderKey: SNCProviderKey,
		DisplayData: FWPM_DISPLAY_DATA0{Name: provName, Description: provDesc},
		Flags:       FWPM_PROVIDER_FLAG_PERSISTENT,
	}
	if err := fwpmProviderAdd(engine, &prov); err != nil {
		return err
	}
	runtime.KeepAlive(provName)
	runtime.KeepAlive(provDesc)

	subName, _ := windows.UTF16PtrFromString("SNC Pool Isolation SubLayer")
	subDesc, _ := windows.UTF16PtrFromString("SNC Kernel Pool1/Pool2 Isolation SubLayer")
	sub := FWPM_SUBLAYER0{
		SubLayerKey: SNCSubLayerKey,
		DisplayData: FWPM_DISPLAY_DATA0{Name: subName, Description: subDesc},
		Flags:       FWPM_SUBLAYER_FLAG_PERSISTENT,
		ProviderKey: &SNCProviderKey,
		Weight:      0xFFFF,
	}
	if err := fwpmSubLayerAdd(engine, &sub); err != nil {
		return err
	}
	runtime.KeepAlive(subName)
	runtime.KeepAlive(subDesc)
	return nil
}

type enumeratedFilter struct {
	FilterID uint64
	Flags    uint32
}

func enumerateSNCFilters(engine uintptr) ([]enumeratedFilter, error) {
	seen := make(map[uint64]bool)
	var out []enumeratedFilter
	for _, layer := range allALELayers() {
		tmpl := &FWPM_FILTER_ENUM_TEMPLATE0{
			ProviderKey: &SNCProviderKey,
			LayerKey:    layer,
			EnumType:    FWP_FILTER_ENUM_OVERLAPPING,
			Flags:       FWP_FILTER_ENUM_FLAG_INCLUDE_BOOTTIME | FWP_FILTER_ENUM_FLAG_INCLUDE_DISABLED,
			ActionMask:  0xFFFFFFFF,
		}
		eh, err := fwpmFilterCreateEnumHandle(engine, tmpl)
		if err != nil {
			return nil, err
		}
		for {
			entries, freeTarget, err := fwpmFilterEnum(engine, eh, 128)
			if err != nil {
				_ = fwpmFilterDestroyEnumHandle(engine, eh)
				return nil, err
			}
			if len(entries) == 0 {
				break
			}
			for _, f := range entries {
				if f == nil {
					continue
				}
				if f.ProviderKey != nil && *f.ProviderKey == SNCProviderKey && f.SubLayerKey == SNCSubLayerKey {
					if !seen[f.FilterId] {
						seen[f.FilterId] = true
						out = append(out, enumeratedFilter{FilterID: f.FilterId, Flags: f.Flags})
					}
				}
			}
			fwpmFreeMemoryPtr(freeTarget)
			if len(entries) < 128 {
				break
			}
		}
		if err := fwpmFilterDestroyEnumHandle(engine, eh); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func deleteAllSNCFilters(engine uintptr) error {
	filters, err := enumerateSNCFilters(engine)
	if err != nil {
		return err
	}
	for _, f := range filters {
		if err := fwpmFilterDeleteById(engine, f.FilterID); err != nil {
			return err
		}
	}
	return nil
}

func addFilter(engine uintptr, key windows.GUID, flags uint32, layer windows.GUID, action uint32, weight uint8, name string, conds []FWPM_FILTER_CONDITION0) error {
	_, err := addFilterReturnID(engine, key, flags, layer, action, weight, name, conds)
	return err
}

func addFilterReturnID(engine uintptr, key windows.GUID, flags uint32, layer windows.GUID, action uint32, weight uint8, name string, conds []FWPM_FILTER_CONDITION0) (uint64, error) {
	// Guard against mutually exclusive BOOTTIME + PERSISTENT flags on one object.
	if (flags&FWPM_FILTER_FLAG_BOOTTIME) != 0 && (flags&FWPM_FILTER_FLAG_PERSISTENT) != 0 {
		return 0, fmt.Errorf("WFP filter cannot combine BOOTTIME and PERSISTENT flags")
	}
	namePtr, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0, err
	}
	var condPtr *FWPM_FILTER_CONDITION0
	if len(conds) > 0 {
		condPtr = &conds[0]
	}
	filter := &FWPM_FILTER0{
		FilterKey:           key,
		DisplayData:         FWPM_DISPLAY_DATA0{Name: namePtr},
		Flags:               flags,
		ProviderKey:         &SNCProviderKey,
		LayerKey:            layer,
		SubLayerKey:         SNCSubLayerKey,
		Weight:              FWP_VALUE0{Type: FWP_UINT8, Value: uintptr(weight)},
		NumFilterConditions: uint32(len(conds)),
		FilterCondition:     condPtr,
		Action:              FWPM_ACTION0{Type: action},
	}
	// Ensure idempotent replacement if an identical filter key already exists.
	_ = fwpmFilterDeleteByKey(engine, &key)
	id, err := fwpmFilterAdd(engine, filter)
	runtime.KeepAlive(namePtr)
	runtime.KeepAlive(conds)
	return id, err
}

func allALELayers() []windows.GUID {
	return []windows.GUID{
		FWPM_LAYER_ALE_AUTH_CONNECT_V4,
		FWPM_LAYER_ALE_AUTH_CONNECT_V6,
		FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
		FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
	}
}

func allV4ALELayers() []windows.GUID {
	return []windows.GUID{
		FWPM_LAYER_ALE_AUTH_CONNECT_V4,
		FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
	}
}

func deterministicGUID(seed string) windows.GUID {
	sum := sha256.Sum256([]byte(seed))
	var g windows.GUID
	g.Data1 = binary.LittleEndian.Uint32(sum[0:4])
	g.Data2 = binary.LittleEndian.Uint16(sum[4:6])
	g.Data3 = (binary.LittleEndian.Uint16(sum[6:8]) & 0x0FFF) | 0x4000
	copy(g.Data4[:], sum[8:16])
	g.Data4[0] = (g.Data4[0] & 0x3F) | 0x80
	return g
}

// buildServiceMatchSD constructs a self-relative SECURITY_DESCRIPTOR byte slice
// granting FWP_ACTRL_MATCH_FILTER (1) to NT SERVICE\<serviceName>.
func buildServiceMatchSD(serviceName string) ([]byte, error) {
	sid, _, _, err := windows.LookupSID("", `NT SERVICE\`+serviceName)
	if err != nil {
		return nil, fmt.Errorf("LookupSID(NT SERVICE\\%s): %w", serviceName, err)
	}
	ea := []windows.EXPLICIT_ACCESS{
		{
			AccessPermissions: 0x00000001, // FWP_ACTRL_MATCH_FILTER
			AccessMode:        windows.GRANT_ACCESS,
			Inheritance:       windows.NO_INHERITANCE,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_WELL_KNOWN_GROUP,
				TrusteeValue: windows.TrusteeValueFromSID(sid),
			},
		},
	}
	sd, err := windows.BuildSecurityDescriptor(nil, nil, ea, nil, nil)
	if err != nil {
		return nil, fmt.Errorf("BuildSecurityDescriptor: %w", err)
	}
	length := sd.Length()
	if length == 0 {
		return nil, fmt.Errorf("empty security descriptor")
	}
	raw := unsafe.Slice((*byte)(unsafe.Pointer(sd)), length)
	out := make([]byte, length)
	copy(out, raw)
	return out, nil
}

func applyGlobalIPv6LeakShield(engine uintptr, keepAlive *[]any) error {
	v6Layers := []windows.GUID{
		FWPM_LAYER_ALE_AUTH_CONNECT_V6,
		FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
	}
	for _, flag := range []uint32{FWPM_FILTER_FLAG_BOOTTIME, FWPM_FILTER_FLAG_PERSISTENT} {
		for idx, layer := range v6Layers {
			key := deterministicGUID(fmt.Sprintf("sw-v6-blk|%d|%d", flag, idx))
			if err := addFilter(engine, key, flag, layer, FWP_ACTION_BLOCK, weightGlobalBlock, "SNC Global IPv6 Leak Block", nil); err != nil {
				return err
			}
		}
	}

	safeV6CIDRs := []string{"::1/128", "fe80::/10", "fc00::/7", "ff00::/8"}
	for _, cidr := range safeV6CIDRs {
		_, ipNet, err := net.ParseCIDR(cidr)
		if err != nil {
			continue
		}
		ip16 := ipNet.IP.To16()
		ones, _ := ipNet.Mask.Size()
		if ip16 == nil {
			continue
		}
		mask := &FWP_V6_ADDR_AND_MASK{PrefixLength: uint8(ones)}
		copy(mask.Addr[:], ip16)
		cond := []FWPM_FILTER_CONDITION0{
			{
				FieldKey:  FWPM_CONDITION_IP_REMOTE_ADDRESS,
				MatchType: FWP_MATCH_EQUAL,
				ConditionValue: FWP_CONDITION_VALUE0{
					Type:  FWP_V6_ADDR_MASK,
					Value: uintptr(unsafe.Pointer(mask)),
				},
			},
		}
		*keepAlive = append(*keepAlive, mask, cond)
		for _, flag := range []uint32{FWPM_FILTER_FLAG_BOOTTIME, FWPM_FILTER_FLAG_PERSISTENT} {
			for idx, layer := range v6Layers {
				key := deterministicGUID(fmt.Sprintf("sw-v6-safe|%d|%d|%s", flag, idx, cidr))
				if err := addFilter(engine, key, flag, layer, FWP_ACTION_PERMIT, weightGlobalSafePermit, "SNC Local IPv6 Permit", cond); err != nil {
					return err
				}
			}
		}
	}

	// Block DNS over IPv6 (UDP/TCP 53, including fe80::1 router RA DNS) above weightGlobalSafePermit
	// so Windows Dnscache never collects AAAA records for global IPv6 endpoints blocked by the leak shield.
	for _, proto := range []uint8{IPPROTO_UDP, IPPROTO_TCP} {
		dnsV6Cond := []FWPM_FILTER_CONDITION0{
			{
				FieldKey:  FWPM_CONDITION_IP_REMOTE_PORT,
				MatchType: FWP_MATCH_EQUAL,
				ConditionValue: FWP_CONDITION_VALUE0{
					Type:  FWP_UINT16,
					Value: uintptr(uint16(53)),
				},
			},
			{
				FieldKey:  FWPM_CONDITION_IP_PROTOCOL,
				MatchType: FWP_MATCH_EQUAL,
				ConditionValue: FWP_CONDITION_VALUE0{
					Type:  FWP_UINT8,
					Value: uintptr(proto),
				},
			},
		}
		*keepAlive = append(*keepAlive, dnsV6Cond)
		for _, flag := range []uint32{FWPM_FILTER_FLAG_BOOTTIME, FWPM_FILTER_FLAG_PERSISTENT} {
			key := deterministicGUID(fmt.Sprintf("sw-v6-dns-blk|%d|%d", flag, proto))
			if err := addFilter(engine, key, flag, FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWP_ACTION_BLOCK, weightXrayPermit, "SNC Block IPv6 DNS Leak", dnsV6Cond); err != nil {
				return err
			}
		}
	}
	return nil
}

func applyLoopbackPermit(engine uintptr, keepAlive *[]any) error {
	cond := []FWPM_FILTER_CONDITION0{
		{
			FieldKey:  FWPM_CONDITION_FLAGS,
			MatchType: FWP_MATCH_FLAGS_ALL_SET,
			ConditionValue: FWP_CONDITION_VALUE0{
				Type:  FWP_UINT32,
				Value: uintptr(FWP_CONDITION_FLAG_IS_LOOPBACK),
			},
		},
	}
	*keepAlive = append(*keepAlive, cond)
	for _, flag := range []uint32{FWPM_FILTER_FLAG_BOOTTIME, FWPM_FILTER_FLAG_PERSISTENT} {
		for idx, layer := range allALELayers() {
			key := deterministicGUID(fmt.Sprintf("sw-loopback-perm|%d|%d", flag, idx))
			if err := addFilter(engine, key, flag, layer, FWP_ACTION_PERMIT, weightGlobalSafePermit, "SNC Loopback Traffic Permit", cond); err != nil {
				return err
			}
		}
	}
	return nil
}

func applyGlobalStrictKillSwitch(engine uintptr, pol *core.PoolPolicy, keepAlive *[]any) error {
	var blobsToFree []*FWP_BYTE_BLOB
	defer func() {
		for _, b := range blobsToFree {
			p := b
			fwpmFreeMemoryPtr(unsafe.Pointer(&p))
		}
	}()

	for _, flag := range []uint32{FWPM_FILTER_FLAG_BOOTTIME, FWPM_FILTER_FLAG_PERSISTENT} {
		key := deterministicGUID(fmt.Sprintf("sw-ks-blk|%d", flag))
		if err := addFilter(engine, key, flag, FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWP_ACTION_BLOCK, weightGlobalBlock, "SNC Global Strict KillSwitch V4 Block", nil); err != nil {
			return err
		}
	}

	// Permit DHCPv4 lease discovery/renewal (UDP 68 -> 67) across physical adapters even when Kill-Switch is engaged.
	dhcpCond := []FWPM_FILTER_CONDITION0{
		{
			FieldKey:  FWPM_CONDITION_IP_PROTOCOL,
			MatchType: FWP_MATCH_EQUAL,
			ConditionValue: FWP_CONDITION_VALUE0{
				Type:  FWP_UINT8,
				Value: uintptr(IPPROTO_UDP),
			},
		},
		{
			FieldKey:  FWPM_CONDITION_IP_LOCAL_PORT,
			MatchType: FWP_MATCH_EQUAL,
			ConditionValue: FWP_CONDITION_VALUE0{
				Type:  FWP_UINT16,
				Value: uintptr(uint16(68)),
			},
		},
		{
			FieldKey:  FWPM_CONDITION_IP_REMOTE_PORT,
			MatchType: FWP_MATCH_EQUAL,
			ConditionValue: FWP_CONDITION_VALUE0{
				Type:  FWP_UINT16,
				Value: uintptr(uint16(67)),
			},
		},
	}
	*keepAlive = append(*keepAlive, dhcpCond)
	for _, flag := range []uint32{FWPM_FILTER_FLAG_BOOTTIME, FWPM_FILTER_FLAG_PERSISTENT} {
		key := deterministicGUID(fmt.Sprintf("sw-ks-dhcp4|%d", flag))
		if err := addFilter(engine, key, flag, FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWP_ACTION_PERMIT, weightGlobalSafePermit, "SNC Global Strict KillSwitch DHCPv4 Permit", dhcpCond); err != nil {
			return err
		}
	}

	safeV4CIDRs := []string{
		"127.0.0.0/8",
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"169.254.0.0/16",
		"255.255.255.255/32",
		"224.0.0.0/4",
	}
	for _, cidr := range safeV4CIDRs {
		_, ipNet, err := net.ParseCIDR(cidr)
		if err != nil {
			continue
		}
		addrU32, ok := IPv4ToHostUint32(ipNet.IP)
		if !ok {
			continue
		}
		maskU32 := binary.BigEndian.Uint32(ipNet.Mask)
		addrMask := &FWP_V4_ADDR_AND_MASK{Addr: addrU32, Mask: maskU32}
		cond := []FWPM_FILTER_CONDITION0{
			{
				FieldKey:  FWPM_CONDITION_IP_REMOTE_ADDRESS,
				MatchType: FWP_MATCH_EQUAL,
				ConditionValue: FWP_CONDITION_VALUE0{
					Type:  FWP_V4_ADDR_MASK,
					Value: uintptr(unsafe.Pointer(addrMask)),
				},
			},
		}
		*keepAlive = append(*keepAlive, addrMask, cond)
		for _, flag := range []uint32{FWPM_FILTER_FLAG_BOOTTIME, FWPM_FILTER_FLAG_PERSISTENT} {
			key := deterministicGUID(fmt.Sprintf("sw-ks-safe|%d|%s", flag, cidr))
			if err := addFilter(engine, key, flag, FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWP_ACTION_PERMIT, weightGlobalSafePermit, "SNC Global Strict KillSwitch LAN/Loopback Permit", cond); err != nil {
				return err
			}
		}
	}

	permitDirectApp := func(tagPrefix, appPath string) error {
		trimmed := strings.TrimSpace(appPath)
		if trimmed == "" {
			return nil
		}
		appBlob, ok, err := fwpmGetOptionalAppId(trimmed)
		if err != nil {
			return err
		}
		if !ok {
			return nil
		}
		blobsToFree = append(blobsToFree, appBlob)
		cond := []FWPM_FILTER_CONDITION0{
			{
				FieldKey:  FWPM_CONDITION_ALE_APP_ID,
				MatchType: FWP_MATCH_EQUAL,
				ConditionValue: FWP_CONDITION_VALUE0{
					Type:  FWP_BYTE_BLOB_TYPE,
					Value: uintptr(unsafe.Pointer(appBlob)),
				},
			},
		}
		*keepAlive = append(*keepAlive, cond)
		for _, flag := range []uint32{FWPM_FILTER_FLAG_BOOTTIME, FWPM_FILTER_FLAG_PERSISTENT} {
			key := deterministicGUID(fmt.Sprintf("%s|%d|%s", tagPrefix, flag, strings.ToLower(trimmed)))
			if err := addFilter(engine, key, flag, FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWP_ACTION_PERMIT, weightGlobalSafePermit, "SNC Direct App KillSwitch Bypass", cond); err != nil {
				return err
			}
		}
		return nil
	}

	for _, appPath := range pol.EffectiveDirectApps() {
		if err := permitDirectApp("sw-ks-dir", appPath); err != nil {
			return err
		}
	}
	if strings.TrimSpace(pol.XrayExePath) != "" {
		svcExe := filepath.Join(filepath.Dir(pol.XrayExePath), "snc-service.exe")
		if _, err := os.Stat(svcExe); err == nil {
			if err := permitDirectApp("sw-ks-svc", svcExe); err != nil {
				return err
			}
		}
	}
	return nil
}

func fwpmGetOptionalAppId(appPath string) (*FWP_BYTE_BLOB, bool, error) {
	blob, err := fwpmGetAppIdFromFileName(appPath)
	if err != nil {
		if isAppFileMissingErr(err) {
			log.Printf("wfp: skipping missing or updated app path %q (%v)", appPath, err)
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("FwpmGetAppIdFromFileName0(%s): %w", appPath, err)
	}
	return blob, true, nil
}

func addDynamicDirectAppPermitOnConnectV4(eng uintptr, appPath string) error {
	if eng == 0 || strings.TrimSpace(appPath) == "" {
		return nil
	}
	appBlob, ok, err := fwpmGetOptionalAppId(appPath)
	if err != nil {
		return err
	}
	if !ok {
		return nil
	}
	defer fwpmFreeMemoryPtr(unsafe.Pointer(&appBlob))

	if err := fwpmTransactionBegin(eng, 0); err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_ = fwpmTransactionAbort(eng)
		}
	}()

	cond := []FWPM_FILTER_CONDITION0{
		{
			FieldKey:  FWPM_CONDITION_ALE_APP_ID,
			MatchType: FWP_MATCH_EQUAL,
			ConditionValue: FWP_CONDITION_VALUE0{
				Type:  FWP_BYTE_BLOB_TYPE,
				Value: uintptr(unsafe.Pointer(appBlob)),
			},
		},
	}
	key := deterministicGUID(fmt.Sprintf("sw-dyn-ks-dir|%s", strings.ToLower(appPath)))
	if _, err := addFilterReturnID(eng, key, FWPM_FILTER_FLAG_NONE, FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWP_ACTION_PERMIT, weightGlobalSafePermit, "SNC Dynamic Direct App KillSwitch Bypass", cond); err != nil {
		return err
	}
	if err := fwpmTransactionCommit(eng); err != nil {
		return err
	}
	committed = true
	runtime.KeepAlive(cond)
	return nil
}
