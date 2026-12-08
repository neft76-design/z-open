//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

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
				select {
				case <-errCh:
				case <-time.After(12 * time.Second):
					log.Printf("warn: controller shutdown exceeded 12s; forcing SERVICE_STOPPED")
				}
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
	localIP  string
	runner   *xray.Runner

	mu               sync.Mutex
	cfgJSON          []byte
	paused           bool
	up               bool
	ifIndex          int
	luid             uint64
	xrayPID          uint32
	reachable        bool
	degraded         bool
	latencyMs        int
	healthErr        string
	lastCheckedAt    string
	restartRequested bool
	notify           chan struct{}
}

func (w *poolWorker) getCfgJSON() []byte {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]byte(nil), w.cfgJSON...)
}

func (w *poolWorker) setCfgJSON(cfg []byte) {
	w.mu.Lock()
	w.cfgJSON = append([]byte(nil), cfg...)
	w.mu.Unlock()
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

func (w *poolWorker) requestRestart(reason string) {
	w.mu.Lock()
	w.restartRequested = true
	if strings.TrimSpace(reason) != "" {
		w.healthErr = reason
	}
	w.mu.Unlock()
	select {
	case w.notify <- struct{}{}:
	default:
	}
}

func (w *poolWorker) takeRestartRequested() bool {
	w.mu.Lock()
	req := w.restartRequested
	w.restartRequested = false
	w.mu.Unlock()
	return req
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
	if up {
		w.reachable = true
		w.degraded = false
		w.healthErr = ""
	} else {
		w.reachable = false
		w.degraded = false
		w.latencyMs = 0
	}
	w.mu.Unlock()
}

func (w *poolWorker) setHealth(reachable, degraded bool, latencyMs int, errMsg string) {
	w.mu.Lock()
	w.reachable = reachable
	w.degraded = degraded
	w.latencyMs = latencyMs
	w.healthErr = errMsg
	w.lastCheckedAt = time.Now().Format("15:04:05")
	w.mu.Unlock()
}

func (w *poolWorker) snapshot() PoolRuntimeStatus {
	w.mu.Lock()
	st := PoolRuntimeStatus{
		ID:            w.spec.ID,
		TunName:       w.spec.Tun.Name,
		LocalIP:       w.localIP,
		Up:            w.up,
		Paused:        w.paused,
		IfIndex:       w.ifIndex,
		XrayPID:       w.xrayPID,
		Reachable:     w.reachable,
		Degraded:      w.degraded,
		LatencyMs:     w.latencyMs,
		HealthError:   w.healthErr,
		LastCheckedAt: w.lastCheckedAt,
	}
	luid := w.luid
	up := w.up
	w.mu.Unlock()
	if up && luid != 0 {
		tx, rx := xray.QueryInterfaceOctets(luid)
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

	uplinkTr := newUplinkTracker(uplink)
	workers := make([]*poolWorker, len(pools))
	for i, pool := range pools {
		cfgJSON, runner, err := buildPoolEngineAndConfig(pol, pool, outbounds[i], uplinkName)
		if err != nil {
			return fmt.Errorf("pool %s config: %w", pool.ID, err)
		}
		if _, err := runner.ValidateConfig(ctx, cfgJSON); err != nil {
			return fmt.Errorf("pool %s validate config: %w", pool.ID, err)
		}
		poolIDForLog := pool.ID
		runner.SetLogCallback(func(line string) {
			trimmed := redactServiceLine(line, allVpnIPs)
			if !shouldLogEngineLine(trimmed) {
				return
			}
			log.Printf("engine[%s]: %s", poolIDForLog, trimmed)
		})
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
		if pol.SystemWideDefault {
			if curUp := uplinkTr.Get(); curUp != nil {
				xray.CleanupSystemWideBypassRoutes(curUp, allVpnIPs)
			}
		}
	}()

	if pol.HasZapretActive() {
		if zErr := zapretMgr.Start(); zErr != nil {
			log.Printf("warn: DPI-Direct zapret startup failed (VPN pools continue normally): %v", zErr)
		}
	}

	healthMon := NewNetworkHealthMonitor(pol, workers, uplinkTr, allVpnIPs)

	watchCtx, watchCancel := context.WithCancel(ctx)
	var bgWg sync.WaitGroup
	bgWg.Add(3)
	go func() {
		defer bgWg.Done()
		NewProcessWatcher(pol, dllPath, pub, wfpMgr).Run(watchCtx)
	}()
	go func() {
		defer bgWg.Done()
		healthMon.Run(watchCtx)
	}()

	ipcHandler := func(req ControlRequest) ControlResponse {
		if resp, handled := handleZapretControlCommand(req, zapretMgr); handled {
			return resp
		}
		switch strings.ToLower(strings.TrimSpace(req.Cmd)) {
		case "", "status":
			resp := buildControlStatus(workers, wfpMgr, zapretMgr)
			resp.Health = healthMon.Snapshot()
			return resp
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
			resp := buildControlStatus(workers, wfpMgr, zapretMgr)
			resp.Health = healthMon.Snapshot()
			return resp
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
			resp := buildControlStatus(workers, wfpMgr, zapretMgr)
			resp.Health = healthMon.Snapshot()
			return resp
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
			runPoolWorker(ctx, pol, worker, wfpMgr, pub, uplinkTr, zapretMgr, healthMon, allVpnIPs)
		}()
	}

	poolWg.Wait()
	watchCancel()
	bgWg.Wait()
	return nil
}

func refreshWorkerUplinkBinding(ctx context.Context, pol *core.PoolPolicy, w *poolWorker, pub *SharedStatePublisher, uplinkTr *uplinkTracker, zapretMgr *ZapretManager, allVpnIPs []string) (changed bool, live *xray.UplinkInterface) {
	live, err := xray.DetectPhysicalUplink()
	if err != nil || live == nil {
		return false, nil
	}
	prev := uplinkTr.Get()
	if prev != nil && prev.Index == live.Index && prev.GatewayIP == live.GatewayIP && strings.EqualFold(prev.Name, live.Name) {
		return false, live
	}
	if prev != nil {
		xray.CleanupSystemWideBypassRoutes(prev, allVpnIPs)
	}
	uplinkTr.Set(live)
	pub.SetPhysicalUplink(uint32(live.Index))
	if zapretMgr != nil {
		zapretMgr.UpdatePhysicalUplink(live.Index)
	}
	if cfgJSON, _, bErr := buildPoolEngineAndConfig(pol, w.spec, w.outbound, live.Name); bErr == nil {
		w.setCfgJSON(cfgJSON)
	}
	return true, live
}

func runPoolWorker(ctx context.Context, pol *core.PoolPolicy, w *poolWorker, wfpMgr *wfp.Manager, pub *SharedStatePublisher, uplinkTr *uplinkTracker, zapretMgr *ZapretManager, healthMon *NetworkHealthMonitor, allVpnIPs []string) {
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

		curUplink := uplinkTr.Get()
		if pol.SystemWideDefault && w.slot == 0 {
			if curUplink != nil {
				if _, live := refreshWorkerUplinkBinding(ctx, pol, w, pub, uplinkTr, zapretMgr, allVpnIPs); live != nil {
					curUplink = live
				}
			}
			if curUplink == nil {
				if waited, _ := detectPhysicalUplinkWithRetry(ctx, false); waited != nil {
					uplinkTr.Set(waited)
					pub.SetPhysicalUplink(uint32(waited.Index))
					if zapretMgr != nil {
						zapretMgr.UpdatePhysicalUplink(waited.Index)
					}
					if cfgJSON, _, bErr := buildPoolEngineAndConfig(pol, w.spec, w.outbound, waited.Name); bErr == nil {
						w.setCfgJSON(cfgJSON)
					}
					curUplink = waited
				}
			}
		}

		tunInfo, err := w.runner.Start(ctx, w.getCfgJSON(), w.spec.Tun.Name, 15*time.Second)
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
			routeErr = xray.ConfigureSystemWideTunRouting(tunInfo, curUplink, allVpnIPs)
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
		_ = w.takeRestartRequested()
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
		lastTick := time.Now()
		ticks := 0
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
				} else if w.takeRestartRequested() {
					log.Printf("pool %s health watchdog triggered clean restart", w.spec.ID)
					healthy = false
				}
			case now := <-ticker.C:
				ticks++
				if now.Sub(lastTick) > 15*time.Second {
					log.Printf("pool %s detected Windows sleep/resume gap (%v); refreshing uplink & reconnecting", w.spec.ID, now.Sub(lastTick).Round(time.Second))
					if pol.SystemWideDefault && w.slot == 0 {
						waitDeadline := time.Now().Add(8 * time.Second)
						for time.Now().Before(waitDeadline) {
							if _, liveUp := refreshWorkerUplinkBinding(ctx, pol, w, pub, uplinkTr, zapretMgr, allVpnIPs); liveUp != nil {
								break
							}
							time.Sleep(500 * time.Millisecond)
						}
					}
					if healthMon != nil {
						healthMon.RecordHeal("восстановление после сна Windows")
					}
					healthy = false
					break
				}
				lastTick = now

				if w.isPaused() {
					healthy = false
					break
				}
				if w.takeRestartRequested() {
					log.Printf("pool %s health watchdog triggered clean restart", w.spec.ID)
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
				if pol.SystemWideDefault && w.slot == 0 && ticks%3 == 0 {
					changed, liveUp := refreshWorkerUplinkBinding(ctx, pol, w, pub, uplinkTr, zapretMgr, allVpnIPs)
					if changed && liveUp != nil {
						log.Printf("pool %s physical uplink changed to %q (ifIndex=%d, gw=%s); reconnecting cleanly", w.spec.ID, liveUp.Name, liveUp.Index, liveUp.GatewayIP)
						if healthMon != nil {
							healthMon.RecordHeal("смена физического адаптера: " + liveUp.Name)
						}
						healthy = false
						break
					}
					if liveUp != nil {
						if !xray.HasBypassHostRoutes(liveUp, allVpnIPs) {
							log.Printf("pool %s detected missing /32 bypass routes on %q; restoring automatically", w.spec.ID, liveUp.Name)
							if err := xray.EnsureSystemWideBypassRoutes(liveUp, allVpnIPs); err != nil {
								log.Printf("warn: restore /32 bypass routes failed: %v", err)
							} else if healthMon != nil {
								healthMon.RecordHeal("восстановлены /32-маршруты аплинка")
							}
						}
						if !xray.HasSystemWideSplitRoutes(tunInfo.Index) {
							log.Printf("pool %s detected missing split-default TUN routes; restoring automatically", w.spec.ID)
							if err := xray.EnsureSystemWideSplitRoutes(tunInfo); err != nil {
								log.Printf("warn: restore TUN split-default routes failed: %v", err)
							} else if healthMon != nil {
								healthMon.RecordHeal("восстановлены маршруты 0.0.0.0/1 на TUN")
							}
						}
					}
				}
			}
		}
		ticker.Stop()
		cleanup()
	}
}

func shouldLogEngineLine(line string) bool {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return false
	}
	low := strings.ToLower(trimmed)
	if strings.Contains(low, " accepted tcp:") || strings.Contains(low, " accepted udp:") {
		for _, kw := range []string{"warn", "error", "fail", "reject", "timeout", "fatal", "closed"} {
			if strings.Contains(low, kw) {
				return true
			}
		}
		return false
	}
	return true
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

// IPC status types are defined in github.com/vital/snc/ipc.

func isServiceNotExistErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return true
	}
	low := strings.ToLower(err.Error())
	return strings.Contains(low, "does not exist") || strings.Contains(low, "specified service does not exist")
}

func isServiceMarkedForDeleteErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, windows.ERROR_SERVICE_MARKED_FOR_DELETE) {
		return true
	}
	low := strings.ToLower(err.Error())
	return strings.Contains(low, "marked for deletion")
}

func terminateProcessPID(pid uint32) {
	if pid <= 4 || pid == uint32(os.Getpid()) {
		return
	}
	h, err := windows.OpenProcess(windows.PROCESS_TERMINATE, false, pid)
	if err != nil {
		return
	}
	_ = windows.TerminateProcess(h, 1)
	_ = windows.CloseHandle(h)
}

func installWindowsService(exePath, policyPath, vlessDpapiPath string) error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()

	deadline := time.Now().Add(4 * time.Second)
	for {
		s, oErr := m.OpenService(serviceName)
		if oErr != nil {
			break
		}
		_ = s.Close()
		if !time.Now().Before(deadline) {
			return fmt.Errorf("service %s already exists", serviceName)
		}
		time.Sleep(200 * time.Millisecond)
	}

	args := []string{
		"--mode=service",
		"--policy=" + policyPath,
	}
	if strings.TrimSpace(vlessDpapiPath) != "" {
		args = append(args, "--vless-dpapi-file="+vlessDpapiPath)
	}
	s, err := m.CreateService(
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
		if isServiceNotExistErr(err) {
			return nil
		}
		return err
	}

	if st, qErr := s.Query(); qErr == nil && st.State != svc.Stopped {
		_, _ = s.Control(svc.Stop)
		deadline := time.Now().Add(8 * time.Second)
		for time.Now().Before(deadline) {
			time.Sleep(200 * time.Millisecond)
			st, qErr = s.Query()
			if qErr != nil || st.State == svc.Stopped {
				break
			}
		}
		if qErr == nil && st.State != svc.Stopped && st.ProcessId > 4 {
			log.Printf("warn: service %s remained in state=%d after 8s; terminating PID %d", serviceName, st.State, st.ProcessId)
			terminateProcessPID(st.ProcessId)
			killDeadline := time.Now().Add(5 * time.Second)
			for time.Now().Before(killDeadline) {
				time.Sleep(200 * time.Millisecond)
				st, qErr = s.Query()
				if qErr != nil || st.State == svc.Stopped {
					break
				}
			}
		}
	}

	delErr := s.Delete()
	// Close the handle immediately so SCM can remove the service entry without waiting.
	_ = s.Close()
	if delErr != nil && !isServiceMarkedForDeleteErr(delErr) && !isServiceNotExistErr(delErr) {
		return delErr
	}

	rmDeadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(rmDeadline) {
		tmp, oErr := m.OpenService(serviceName)
		if oErr != nil {
			if isServiceNotExistErr(oErr) {
				return nil
			}
		} else {
			var tmpPID uint32
			if st, qErr := tmp.Query(); qErr == nil && st.State != svc.Stopped {
				tmpPID = st.ProcessId
			}
			_ = tmp.Close()
			if tmpPID > 4 {
				terminateProcessPID(tmpPID)
			}
		}
		time.Sleep(200 * time.Millisecond)
	}

	if tmp, oErr := m.OpenService(serviceName); oErr == nil {
		_ = tmp.Close()
		return fmt.Errorf("service %s still marked for deletion in SCM after timeout", serviceName)
	} else if !isServiceNotExistErr(oErr) {
		return oErr
	}
	return nil
}
