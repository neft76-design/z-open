//go:build windows

package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/vital/snc/core"
	"github.com/vital/snc/drivers/wfp"
	"github.com/vital/snc/transports/xray"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const (
	serviceName        = "SNCNetworkController"
	serviceDisplayName = "Secure Network Controller Service"
	serviceDescription = "Maintains fail-closed WFP pool isolation barriers and concurrent Xray Wintun tunnels before user logon."
)

type sncService struct {
	pol       *core.PoolPolicy
	outbounds []*core.VPNOutboundConfig
}

func (s *sncService) Execute(args []string, r <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	const cmdsAccepted = svc.AcceptStop | svc.AcceptShutdown
	changes <- svc.Status{State: svc.StartPending}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- runController(ctx, s.pol, s.outbounds)
	}()

	changes <- svc.Status{State: svc.Running, Accepts: cmdsAccepted}

	for {
		select {
		case err := <-errCh:
			if err != nil {
				log.Printf("controller stopped with error: %v", err)
				changes <- svc.Status{State: svc.Stopped}
				return true, 1
			}
			changes <- svc.Status{State: svc.Stopped}
			return false, 0
		case c := <-r:
			switch c.Cmd {
			case svc.Interrogate:
				changes <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				changes <- svc.Status{State: svc.StopPending}
				cancel()
				<-errCh
				changes <- svc.Status{State: svc.Stopped}
				return false, 0
			default:
				log.Printf("unexpected service control request #%d", c)
			}
		}
	}
}

type poolWorker struct {
	slot     int
	spec     core.VpnPoolSpec
	outbound *core.VPNOutboundConfig
	cfgJSON  []byte
	localIP  string
	runner   *xray.Runner

	mu      sync.Mutex
	paused  bool
	up      bool
	ifIndex int
	luid    uint64
	xrayPID uint32
	notify  chan struct{}
}

func (w *poolWorker) setPaused(p bool) {
	w.mu.Lock()
	w.paused = p
	w.mu.Unlock()
	select {
	case w.notify <- struct{}{}:
	default:
	}
}

func (w *poolWorker) isPaused() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.paused
}

func (w *poolWorker) setRuntime(up bool, ifIndex int, luid uint64, pid uint32) {
	w.mu.Lock()
	w.up = up
	w.ifIndex = ifIndex
	w.luid = luid
	w.xrayPID = pid
	w.mu.Unlock()
}

func (w *poolWorker) snapshot() PoolRuntimeStatus {
	w.mu.Lock()
	defer w.mu.Unlock()
	st := PoolRuntimeStatus{
		ID:      w.spec.ID,
		TunName: w.spec.Tun.Name,
		LocalIP: w.localIP,
		Up:      w.up,
		Paused:  w.paused,
		IfIndex: w.ifIndex,
		XrayPID: w.xrayPID,
	}
	if w.up && w.luid != 0 {
		tx, rx := queryIfOctets(w.luid)
		st.TxBytes = tx
		st.RxBytes = rx
	}
	return st
}

// detectPhysicalUplinkWithRetry polls for an active physical IPv4 uplink for up to 20s.
func detectPhysicalUplinkWithRetry(ctx context.Context, required bool) (*xray.UplinkInterface, error) {
	deadline := time.Now().Add(20 * time.Second)
	for {
		up, uErr := xray.DetectPhysicalUplink()
		if uErr == nil && up != nil {
			log.Printf("Physical uplink detected: %q (ifIndex=%d)", up.Name, up.Index)
			return up, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if time.Now().After(deadline) {
			if required {
				return nil, fmt.Errorf("active physical IPv4 uplink required: %w", uErr)
			}
			return nil, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(1 * time.Second):
		}
	}
}

func handleZapretControlCommand(req ControlRequest, zapretMgr *ZapretManager) (ControlResponse, bool) {
	switch strings.ToLower(strings.TrimSpace(req.Cmd)) {
	case "zapret-status":
		return ControlResponse{
			OK:          true,
			Zapret:      zapretMgr.Status(),
			ZapretProbe: zapretMgr.GetProbeStatus(),
		}, true
	case "zapret-apply-strategy":
		if err := zapretMgr.ApplyStrategy(req.StrategyID, req.CustomArgs); err != nil {
			return ControlResponse{OK: false, Error: err.Error(), Zapret: zapretMgr.Status()}, true
		}
		return ControlResponse{OK: true, Zapret: zapretMgr.Status()}, true
	case "zapret-toggle":
		en := true
		if req.Enabled != nil {
			en = *req.Enabled
		}
		if err := zapretMgr.SetEnabled(en); err != nil {
			return ControlResponse{OK: false, Error: err.Error(), Zapret: zapretMgr.Status()}, true
		}
		return ControlResponse{OK: true, Zapret: zapretMgr.Status()}, true
	case "zapret-probe-start":
		st, err := zapretMgr.StartProbe(req)
		if err != nil {
			return ControlResponse{OK: false, Error: err.Error(), Zapret: zapretMgr.Status(), ZapretProbe: st}, true
		}
		return ControlResponse{OK: true, Zapret: zapretMgr.Status(), ZapretProbe: st}, true
	case "zapret-probe-status":
		return ControlResponse{
			OK:          true,
			Zapret:      zapretMgr.Status(),
			ZapretProbe: zapretMgr.GetProbeStatus(),
		}, true
	case "zapret-probe-cancel":
		zapretMgr.CancelProbe()
		return ControlResponse{
			OK:          true,
			Zapret:      zapretMgr.Status(),
			ZapretProbe: zapretMgr.GetProbeStatus(),
		}, true
	default:
		return ControlResponse{}, false
	}
}

func runDPIDirectOnlyController(ctx context.Context, pol *core.PoolPolicy, wfpMgr *wfp.Manager) error {
	// Ensure no stale SNC fail-closed WFP filters remain when running standalone DPI-Direct without VPN pools.
	if err := wfpMgr.ClearAll(); err != nil {
		log.Printf("warn: clear WFP barriers in standalone DPI-Direct mode: %v", err)
	}
	uplink, err := detectPhysicalUplinkWithRetry(ctx, true)
	if err != nil {
		return err
	}
	zapretMgr := NewZapretManager(pol, uplink.Index, nil)
	if err := zapretMgr.Start(); err != nil {
		return fmt.Errorf("DPI-Direct standalone startup failed: %w", err)
	}
	defer zapretMgr.Stop()

	watchCtx, watchCancel := context.WithCancel(ctx)
	var bgWg sync.WaitGroup
	bgWg.Add(1)
	go func() {
		defer bgWg.Done()
		err := ServeControlPipe(watchCtx, func(req ControlRequest) ControlResponse {
			if strings.TrimSpace(req.Cmd) == "" || strings.EqualFold(strings.TrimSpace(req.Cmd), "status") {
				return buildControlStatus(nil, wfpMgr, zapretMgr)
			}
			if resp, handled := handleZapretControlCommand(req, zapretMgr); handled {
				resp.DPIDirectOnly = true
				return resp
			}
			return ControlResponse{OK: false, DPIDirectOnly: true, Error: fmt.Sprintf("unsupported command %q in standalone DPI-Direct mode", req.Cmd)}
		})
		if err != nil {
			log.Printf("control pipe stopped: %v", err)
		}
	}()

	log.Printf("Standalone DPI-Direct controller active (ifIndex=%d, WFP barriers=0)", uplink.Index)
	<-ctx.Done()
	watchCancel()
	bgWg.Wait()
	return nil
}

// runController enforces the strict startup & multi-pool isolation invariants:
//  1. Apply and read-back verify WFP BOOTTIME + PERSISTENT barriers BEFORE starting any tunnel.
//  2. Validate Xray-core JSON configs via stdin for every configured VPN pool.
//  3. Launch SharedStatePublisher, ProcessWatcher, Named Pipe admin IPC, and N concurrent pool workers.
func runController(ctx context.Context, pol *core.PoolPolicy, outbounds []*core.VPNOutboundConfig) error {
	wfpMgr := wfp.NewManager()
	if pol.IsDPIDirectOnly() {
		return runDPIDirectOnlyController(ctx, pol, wfpMgr)
	}
	if err := wfpMgr.ApplyStaticBarriers(pol); err != nil {
		return fmt.Errorf("apply static WFP barriers: %w", err)
	}
	status, err := wfpMgr.VerifyBarriers()
	if err != nil {
		return fmt.Errorf("verify static WFP barriers: %w", err)
	}
	if !status.ProviderPresent || !status.SubLayerPresent || status.BootTimeFilters == 0 || status.PersistentFilters == 0 {
		return fmt.Errorf("WFP static barrier read-back incomplete: %+v", status)
	}
	log.Printf("WFP static barriers active (boot=%d, persistent=%d)", status.BootTimeFilters, status.PersistentFilters)

	pools := pol.AllVpnPools()
	if len(outbounds) != len(pools) {
		return fmt.Errorf("outbound count (%d) does not match VPN pool count (%d)", len(outbounds), len(pools))
	}

	var uplink *xray.UplinkInterface
	var allVpnIPs []string
	uplinkName := ""
	for _, pool := range pools {
		allVpnIPs = append(allVpnIPs, pool.VpnServerIPs...)
	}
	if pol.SystemWideDefault || pol.HasZapretActive() {
		var uErr error
		uplink, uErr = detectPhysicalUplinkWithRetry(ctx, pol.SystemWideDefault)
		if uErr != nil {
			return fmt.Errorf("system-wide VPN mode requires an active physical IPv4 uplink: %w", uErr)
		}
		if uplink != nil {
			uplinkName = uplink.Name
		}
	}

	physIdx := 0
	if uplink != nil {
		physIdx = uplink.Index
	}
	zapretMgr := NewZapretManager(pol, physIdx, allVpnIPs)

	workers := make([]*poolWorker, len(pools))
	for i, pool := range pools {
		cfgJSON, runner, err := buildPoolEngineAndConfig(pol, pool, outbounds[i], uplinkName)
		if err != nil {
			return fmt.Errorf("pool %s config: %w", pool.ID, err)
		}
		if _, err := runner.ValidateConfig(ctx, cfgJSON); err != nil {
			return fmt.Errorf("pool %s validate config: %w", pool.ID, err)
		}
		lip, err := pool.Tun.LocalIP()
		if err != nil {
			return err
		}
		workers[i] = &poolWorker{
			slot:     i,
			spec:     pool,
			outbound: outbounds[i],
			cfgJSON:  cfgJSON,
			localIP:  lip,
			runner:   runner,
			notify:   make(chan struct{}, 4),
		}
	}

	pub, pubErr := NewSharedStatePublisher()
	if pubErr != nil {
		return fmt.Errorf("init shared state publisher: %w", pubErr)
	}
	defer pub.Close()
	if pol.SystemWideDefault && uplink != nil {
		pub.SetPhysicalUplink(uint32(uplink.Index))
	}

	exeSelf, _ := os.Executable()
	dllPath := filepath.Join(filepath.Dir(exeSelf), "snc-env-guard.dll")
	if _, err := os.Stat(dllPath); err != nil {
		alt := filepath.Join(filepath.Dir(pol.XrayExePath), "snc-env-guard.dll")
		if _, err2 := os.Stat(alt); err2 == nil {
			dllPath = alt
		}
	}

	defer func() {
		zapretMgr.Stop()
		pub.ClearLiveState()
		if err := wfpMgr.RevokeTunnelPermits(); err != nil {
			log.Printf("warn: revoke TUN permits on exit: %v", err)
		}
		for _, w := range workers {
			_ = w.runner.Stop()
		}
		if pol.SystemWideDefault && uplink != nil {
			xray.CleanupSystemWideBypassRoutes(uplink, allVpnIPs)
		}
	}()

	if pol.HasZapretActive() {
		if zErr := zapretMgr.Start(); zErr != nil {
			log.Printf("warn: DPI-Direct zapret startup failed (VPN pools continue normally): %v", zErr)
		}
	}

	watchCtx, watchCancel := context.WithCancel(ctx)
	var bgWg sync.WaitGroup
	bgWg.Add(2)
	go func() {
		defer bgWg.Done()
		NewProcessWatcher(pol, dllPath, pub, wfpMgr).Run(watchCtx)
	}()

	ipcHandler := func(req ControlRequest) ControlResponse {
		if resp, handled := handleZapretControlCommand(req, zapretMgr); handled {
			return resp
		}
		switch strings.ToLower(strings.TrimSpace(req.Cmd)) {
		case "", "status":
			return buildControlStatus(workers, wfpMgr, zapretMgr)
		case "stop-pool":
			w := findWorkerByID(workers, req.PoolID)
			if w == nil {
				return ControlResponse{OK: false, Error: fmt.Sprintf("unknown pool %q", req.PoolID)}
			}
			w.setPaused(true)
			// Wait briefly for worker loop to stop TUN fail-closed before replying.
			dl := time.Now().Add(5 * time.Second)
			for time.Now().Before(dl) {
				if !w.snapshot().Up {
					break
				}
				time.Sleep(100 * time.Millisecond)
			}
			return buildControlStatus(workers, wfpMgr, zapretMgr)
		case "start-pool":
			w := findWorkerByID(workers, req.PoolID)
			if w == nil {
				return ControlResponse{OK: false, Error: fmt.Sprintf("unknown pool %q", req.PoolID)}
			}
			w.setPaused(false)
			dl := time.Now().Add(15 * time.Second)
			for time.Now().Before(dl) {
				if st := w.snapshot(); st.Up && !st.Paused {
					break
				}
				time.Sleep(150 * time.Millisecond)
			}
			return buildControlStatus(workers, wfpMgr, zapretMgr)
		default:
			return ControlResponse{OK: false, Error: fmt.Sprintf("unsupported control command %q", req.Cmd)}
		}
	}
	go func() {
		defer bgWg.Done()
		if err := ServeControlPipe(watchCtx, ipcHandler); err != nil {
			log.Printf("control pipe stopped: %v", err)
		}
	}()

	var poolWg sync.WaitGroup
	for _, w := range workers {
		worker := w
		poolWg.Add(1)
		go func() {
			defer poolWg.Done()
			runPoolWorker(ctx, pol, worker, wfpMgr, pub, uplink, allVpnIPs)
		}()
	}

	poolWg.Wait()
	watchCancel()
	bgWg.Wait()
	return nil
}

func runPoolWorker(ctx context.Context, pol *core.PoolPolicy, w *poolWorker, wfpMgr *wfp.Manager, pub *SharedStatePublisher, uplink *xray.UplinkInterface, allVpnIPs []string) {
	cleanup := func() {
		w.setRuntime(false, 0, 0, 0)
		pub.ClearPoolState(w.slot, pol)
		_ = wfpMgr.RevokePoolTunnelPermits(w.spec.ID)
		_ = w.runner.Stop()
	}

	for {
		if ctx.Err() != nil {
			cleanup()
			return
		}
		if w.isPaused() {
			cleanup()
			select {
			case <-ctx.Done():
				return
			case <-w.notify:
				continue
			}
		}

		tunInfo, err := w.runner.Start(ctx, w.cfgJSON, w.spec.Tun.Name, 15*time.Second)
		if err != nil {
			if ctx.Err() != nil {
				cleanup()
				return
			}
			log.Printf("pool %s tunnel start failed (fail-closed barriers remain active): %v", w.spec.ID, err)
			cleanup()
			select {
			case <-ctx.Done():
				return
			case <-w.notify:
			case <-time.After(3 * time.Second):
			}
			continue
		}

		var routeErr error
		if pol.SystemWideDefault && w.slot == 0 {
			routeErr = xray.ConfigureSystemWideTunRouting(tunInfo, uplink, allVpnIPs)
		} else {
			routeErr = xray.ConfigureIsolatedTunRouting(tunInfo, w.spec.Tun.Metric)
		}
		if routeErr != nil {
			log.Printf("pool %s configure TUN routing failed (stopping tunnel): %v", w.spec.ID, routeErr)
			cleanup()
			select {
			case <-ctx.Done():
				return
			case <-w.notify:
			case <-time.After(3 * time.Second):
			}
			continue
		}

		var wfpErr error
		if pol.SystemWideDefault && w.slot == 0 {
			wfpErr = wfpMgr.ActivateSystemWidePool1Permits(pol, tunInfo.LUID)
		} else {
			wfpErr = wfpMgr.ActivatePoolTunnelPermits(w.spec, tunInfo.LUID)
		}
		if wfpErr != nil {
			log.Printf("pool %s activate TUN permits failed (revoking & stopping tunnel): %v", w.spec.ID, wfpErr)
			cleanup()
			select {
			case <-ctx.Done():
				return
			case <-w.notify:
			case <-time.After(3 * time.Second):
			}
			continue
		}

		xpid := w.runner.PID()
		if xpid == 0 {
			if core.EngineForProtocol(w.outbound) == "singbox" && strings.TrimSpace(pol.SingBoxExePath) != "" {
				xpid, _ = FindProcessPIDByName(filepath.Base(pol.SingBoxExePath))
			} else {
				xpid, _ = FindProcessPIDByName(filepath.Base(pol.XrayExePath))
			}
		}
		w.setRuntime(true, tunInfo.Index, tunInfo.LUID, xpid)
		if err := pub.PublishPoolState(w.slot, w.localIP, tunInfo.Index, xpid, pol); err != nil {
			log.Printf("warn: pool %s publish live state failed: %v", w.spec.ID, err)
		}

		tunFilters := 0
		if vb, vErr := wfpMgr.VerifyBarriers(); vErr == nil && vb != nil {
			tunFilters = vb.TunnelFilters
		}
		log.Printf("Pool %s tunnel UP (%s, ifIndex=%d, LUID=%d, tunIP=%s, xrayPID=%d, wfpTunnel=%d, strictKS=%v), Outbound=%s",
			w.spec.ID, tunInfo.Name, tunInfo.Index, tunInfo.LUID, w.localIP, xpid, tunFilters, pol.SystemWideStrictKillSwitch, w.outbound.RedactedString())

		ticker := time.NewTicker(1 * time.Second)
		healthy := true
		for healthy {
			select {
			case <-ctx.Done():
				ticker.Stop()
				cleanup()
				return
			case <-w.notify:
				if w.isPaused() {
					log.Printf("pool %s paused via admin IPC; revoking TUN permits (fail-closed)", w.spec.ID)
					healthy = false
				}
			case <-ticker.C:
				if w.isPaused() {
					healthy = false
					break
				}
				if !w.runner.IsRunning() {
					log.Printf("pool %s xray stopped unexpectedly; revoking TUN permits (fail-closed)", w.spec.ID)
					healthy = false
					break
				}
				if info, err := xray.LookupInterfaceLUID(w.spec.Tun.Name); err != nil || info.LUID != tunInfo.LUID {
					log.Printf("pool %s TUN %s unavailable (%v); revoking TUN permits (fail-closed)", w.spec.ID, w.spec.Tun.Name, err)
					healthy = false
					break
				}
			}
		}
		ticker.Stop()
		cleanup()
	}
}

func findWorkerByID(workers []*poolWorker, poolID string) *poolWorker {
	target := strings.ToLower(strings.TrimSpace(poolID))
	for _, w := range workers {
		if strings.ToLower(w.spec.ID) == target {
			return w
		}
	}
	return nil
}

func buildControlStatus(workers []*poolWorker, wfpMgr *wfp.Manager, zapretMgr *ZapretManager) ControlResponse {
	pools := make([]PoolRuntimeStatus, len(workers))
	for i, w := range workers {
		pools[i] = w.snapshot()
	}
	st, err := wfpMgr.VerifyBarriers()
	resp := ControlResponse{
		OK:            err == nil,
		DPIDirectOnly: len(workers) == 0 && zapretMgr != nil,
		Pools:         pools,
		WFP:           st,
	}
	if zapretMgr != nil {
		resp.Zapret = zapretMgr.Status()
		resp.ZapretProbe = zapretMgr.GetProbeStatus()
	}
	if err != nil {
		resp.Error = err.Error()
	}
	return resp
}

var (
	iphlpapiMod      = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetIfEntry2  = iphlpapiMod.NewProc("GetIfEntry2")
)

// mibIfRow2 matches Windows amd64 MIB_IF_ROW2 (netioapi.h, 1352 bytes):
// InOctets at offset 1208, OutOctets at offset 1280.
type mibIfRow2 struct {
	InterfaceLuid               uint64
	InterfaceIndex              uint32
	InterfaceGuid               [16]byte
	Alias                       [257]uint16
	Description                 [257]uint16
	PhysicalAddressLength       uint32
	PhysicalAddress             [32]byte
	PermanentPhysicalAddress    [32]byte
	Mtu                         uint32
	Type                        uint32
	TunnelType                  int32
	MediaType                   int32
	PhysicalMediumType          int32
	AccessType                  int32
	DirectionType               int32
	InterfaceAndOperStatusFlags uint32
	OperStatus                  int32
	AdminStatus                 int32
	MediaConnectState           int32
	NetworkGuid                 [16]byte
	ConnectionType              int32
	_                           uint32 // 8-byte alignment padding before ULONG64 speeds
	TransmitLinkSpeed           uint64
	ReceiveLinkSpeed            uint64
	InOctets                    uint64
	InUcastPkts                 uint64
	InNUcastPkts                uint64
	InDiscards                  uint64
	InErrors                    uint64
	InUnknownProtos             uint64
	InUcastOctets               uint64
	InMulticastOctets           uint64
	InBroadcastOctets           uint64
	OutOctets                   uint64
	OutUcastPkts                uint64
	OutNUcastPkts               uint64
	OutDiscards                 uint64
	OutErrors                   uint64
	OutUcastOctets              uint64
	OutMulticastOctets          uint64
	OutBroadcastOctets          uint64
	OutQLen                     uint64
}

// queryIfOctets calls GetIfEntry2 on MIB_IF_ROW2 and returns outbound/inbound byte counts.
func queryIfOctets(luid uint64) (tx uint64, rx uint64) {
	if luid == 0 {
		return 0, 0
	}
	var row mibIfRow2
	row.InterfaceLuid = luid
	r1, _, _ := procGetIfEntry2.Call(uintptr(unsafe.Pointer(&row)))
	if r1 != 0 {
		return 0, 0
	}
	return row.OutOctets, row.InOctets
}

func installWindowsService(exePath, policyPath, vlessDpapiPath string) error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()

	s, err := m.OpenService(serviceName)
	if err == nil {
		s.Close()
		return fmt.Errorf("service %s already exists", serviceName)
	}

	args := []string{
		"--mode=service",
		"--policy=" + policyPath,
	}
	if strings.TrimSpace(vlessDpapiPath) != "" {
		args = append(args, "--vless-dpapi-file="+vlessDpapiPath)
	}
	s, err = m.CreateService(
		serviceName,
		exePath,
		mgr.Config{
			DisplayName:  serviceDisplayName,
			Description:  serviceDescription,
			StartType:    mgr.StartAutomatic,
			ErrorControl: mgr.ErrorNormal,
			Dependencies: []string{"BFE"},
		},
		args...,
	)
	if err != nil {
		return err
	}
	defer s.Close()
	return nil
}

func uninstallWindowsService() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()

	s, err := m.OpenService(serviceName)
	if err != nil {
		return err
	}
	defer s.Close()

	if st, qErr := s.Query(); qErr == nil && st.State != svc.Stopped {
		_, _ = s.Control(svc.Stop)
		deadline := time.Now().Add(15 * time.Second)
		for time.Now().Before(deadline) {
			time.Sleep(250 * time.Millisecond)
			st, qErr = s.Query()
			if qErr != nil || st.State == svc.Stopped {
				break
			}
		}
	}
	return s.Delete()
}
