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
	const cmdsAccepted = svc.AcceptStop | svc.AcceptShutdown | svc.AcceptPowerEvent
	changes <- svc.Status{State: svc.StartPending}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	powerResumeCh := make(chan string, 4)
	errCh := make(chan error, 1)
	go func() {
		errCh <- runController(ctx, s.pol, s.outbounds, powerResumeCh)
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
			case svc.PowerEvent:
				// 7 = PBT_APMRESUMESUSPEND, 18 = PBT_APMRESUMEAUTOMATIC (Modern Standby & S3)
				if c.EventType == 7 || c.EventType == 18 {
					evName := "PBT_APMRESUMEAUTOMATIC"
					if c.EventType == 7 {
						evName = "PBT_APMRESUMESUSPEND"
					}
					select {
					case powerResumeCh <- evName:
					default:
					}
				}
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
	slot       int
	spec       core.VpnPoolSpec
	outbound   *core.VPNOutboundConfig
	localIP    string
	runner     *xray.Runner
	relayPorts map[string]uint16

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

// waitForReachablePhysicalUplink waits briefly after wake for the physical NIC to pass direct DNS packets
// before bringing up Wintun so WLAN AutoConfig NCSI checks are not tripped prematurely.
func waitForReachablePhysicalUplink(ctx context.Context, maxWait time.Duration) *xray.UplinkInterface {
	if maxWait <= 0 {
		maxWait = 12 * time.Second
	}
	deadline := time.Now().Add(maxWait)
	var lastUp *xray.UplinkInterface
	for {
		if ctx.Err() != nil {
			return lastUp
		}
		if up, err := xray.DetectPhysicalUplink(); err == nil && up != nil && up.Index > 0 {
			lastUp = up
			if _, dErr := xray.ProbeUDPDNSContext(ctx, "ya.ru", "77.88.8.8", 1200*time.Millisecond, up.Index, ""); dErr == nil {
				return up
			}
			if ctx.Err() == nil {
				if _, dErr2 := xray.ProbeUDPDNSContext(ctx, "google.com", "8.8.8.8", 1200*time.Millisecond, up.Index, ""); dErr2 == nil {
					return up
				}
			}
		}
		if ctx.Err() != nil || time.Now().After(deadline) {
			return lastUp
		}
		select {
		case <-ctx.Done():
			return lastUp
		case <-time.After(500 * time.Millisecond):
		}
	}
}

var procDnsFlushResolverCache = windows.NewLazySystemDLL("dnsapi.dll").NewProc("DnsFlushResolverCache")

func flushWindowsDNSCache() {
	r1, _, err := procDnsFlushResolverCache.Call()
	if r1 == 0 {
		log.Printf("warn: DnsFlushResolverCache failed: %v", err)
	}
}

// runController enforces the strict startup & multi-pool isolation invariants:
//  1. Apply and read-back verify WFP BOOTTIME + PERSISTENT barriers BEFORE starting any tunnel.
//  2. Validate Xray-core JSON configs via stdin for every configured VPN pool.
//  3. Launch SharedStatePublisher, ProcessWatcher, Named Pipe admin IPC, and N concurrent pool workers.
func runController(ctx context.Context, pol *core.PoolPolicy, outbounds []*core.VPNOutboundConfig, powerResumeCh <-chan string) error {
	wfpMgr := wfp.NewManager()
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
	if pol.SystemWideDefault {
		var uErr error
		uplink, uErr = detectPhysicalUplinkWithRetry(ctx, pol.SystemWideDefault)
		if uErr != nil {
			return fmt.Errorf("system-wide VPN mode requires an active physical IPv4 uplink: %w", uErr)
		}
		if uplink != nil {
			uplinkName = uplink.Name
		}
	}

	uplinkTr := newUplinkTracker(uplink)
	relayPorts := allocatePoolRelayPorts(pools)
	workers := make([]*poolWorker, len(pools))
	for i, pool := range pools {
		cfgJSON, runner, err := buildPoolEngineAndConfig(pol, pool, outbounds[i], uplinkName, relayPorts)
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
			slot:       i,
			spec:       pool,
			outbound:   outbounds[i],
			cfgJSON:    cfgJSON,
			localIP:    lip,
			runner:     runner,
			relayPorts: relayPorts,
			notify:     make(chan struct{}, 4),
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
		pub.ClearLiveState()
		if err := wfpMgr.CloseDynamicDirectSession(); err != nil {
			log.Printf("warn: close dynamic direct WFP session on exit: %v", err)
		}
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

	healthMon := NewNetworkHealthMonitor(pol, workers, uplinkTr, allVpnIPs)
	watcher := NewProcessWatcher(pol, dllPath, pub, wfpMgr)

	watchCtx, watchCancel := context.WithCancel(ctx)
	var bgWg sync.WaitGroup
	bgWg.Add(3)
	go func() {
		defer bgWg.Done()
		watcher.Run(watchCtx)
	}()
	go func() {
		defer bgWg.Done()
		healthMon.Run(watchCtx)
	}()
	if powerResumeCh != nil {
		bgWg.Add(1)
		go func() {
			defer bgWg.Done()
			for {
				var evName string
				select {
				case <-watchCtx.Done():
					return
				case evName = <-powerResumeCh:
				}
				// Coalesce burst resume notifications while Wi-Fi/DHCP/NLA settles after wake.
				timer := time.NewTimer(5 * time.Second)
				debouncing := true
				for debouncing {
					select {
					case <-watchCtx.Done():
						timer.Stop()
						return
					case ev2 := <-powerResumeCh:
						evName = ev2
					case <-timer.C:
						debouncing = false
					}
				}
				log.Printf("power: Windows resume (%s); refreshing physical uplink, DNS cache, SHM and tunnels", evName)
				liveUp := waitForReachablePhysicalUplink(watchCtx, 12*time.Second)
				if liveUp != nil {
					log.Printf("Physical uplink detected: %q (ifIndex=%d)", liveUp.Name, liveUp.Index)
					prev := uplinkTr.Get()
					if prev != nil && (prev.Index != liveUp.Index || prev.GatewayIP != liveUp.GatewayIP || !strings.EqualFold(prev.Name, liveUp.Name)) {
						xray.CleanupSystemWideBypassRoutes(prev, allVpnIPs)
					}
					uplinkTr.Set(liveUp)
					pub.SetPhysicalUplink(uint32(liveUp.Index))
					if pol.SystemWideDefault {
						if rErr := xray.EnsureSystemWideBypassRoutes(liveUp, allVpnIPs); rErr != nil {
							log.Printf("warn: power resume ensure /32 bypass routes failed: %v", rErr)
						}
					}
				}
				flushWindowsDNSCache()
				watcher.TriggerRescan()
				healthMon.RecordHeal("пробуждение Windows (" + evName + ")")
				for _, w := range workers {
					if w.isPaused() {
						continue
					}
					if liveUp != nil && pol.SystemWideDefault && w.slot == 0 {
						if cfgJSON, _, bErr := buildPoolEngineAndConfig(pol, w.spec, w.outbound, liveUp.Name, w.relayPorts); bErr == nil {
							w.setCfgJSON(cfgJSON)
						}
					}
					w.requestRestart("пробуждение Windows (" + evName + ")")
				}
			}
		}()
	}

	ipcHandler := func(req ControlRequest) ControlResponse {
		switch strings.ToLower(strings.TrimSpace(req.Cmd)) {
		case "", "status":
			resp := buildControlStatus(workers, wfpMgr)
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
			resp := buildControlStatus(workers, wfpMgr)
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
			resp := buildControlStatus(workers, wfpMgr)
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
			runPoolWorker(ctx, pol, worker, wfpMgr, pub, watcher, uplinkTr, healthMon, allVpnIPs)
		}()
	}

	poolWg.Wait()
	watchCancel()
	bgWg.Wait()
	return nil
}

func refreshWorkerUplinkBinding(ctx context.Context, pol *core.PoolPolicy, w *poolWorker, pub *SharedStatePublisher, uplinkTr *uplinkTracker, allVpnIPs []string) (changed bool, live *xray.UplinkInterface) {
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
	if cfgJSON, _, bErr := buildPoolEngineAndConfig(pol, w.spec, w.outbound, live.Name, w.relayPorts); bErr == nil {
		w.setCfgJSON(cfgJSON)
	}
	return true, live
}

func runPoolWorker(ctx context.Context, pol *core.PoolPolicy, w *poolWorker, wfpMgr *wfp.Manager, pub *SharedStatePublisher, watcher *ProcessWatcher, uplinkTr *uplinkTracker, healthMon *NetworkHealthMonitor, allVpnIPs []string) {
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
				if _, live := refreshWorkerUplinkBinding(ctx, pol, w, pub, uplinkTr, allVpnIPs); live != nil {
					curUplink = live
				}
			}
			if curUplink == nil {
				if waited, _ := detectPhysicalUplinkWithRetry(ctx, false); waited != nil {
					uplinkTr.Set(waited)
					pub.SetPhysicalUplink(uint32(waited.Index))
					if cfgJSON, _, bErr := buildPoolEngineAndConfig(pol, w.spec, w.outbound, waited.Name, w.relayPorts); bErr == nil {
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
		lastWallUnix := lastTick.Unix()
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
				wallGap := now.Unix() - lastWallUnix
				monoGap := now.Sub(lastTick)
				if monoGap > 15*time.Second || wallGap > 15 {
					log.Printf("pool %s detected Windows sleep/resume gap (mono=%v, wall=%ds); refreshing uplink & reconnecting", w.spec.ID, monoGap.Round(time.Second), wallGap)
					if pol.SystemWideDefault && w.slot == 0 {
						waitDeadline := time.Now().Add(8 * time.Second)
						for time.Now().Before(waitDeadline) {
							if _, liveUp := refreshWorkerUplinkBinding(ctx, pol, w, pub, uplinkTr, allVpnIPs); liveUp != nil {
								break
							}
							time.Sleep(500 * time.Millisecond)
						}
					}
					flushWindowsDNSCache()
					if watcher != nil {
						watcher.TriggerRescan()
					}
					if healthMon != nil {
						healthMon.RecordHeal("восстановление после сна Windows")
					}
					healthy = false
					break
				}
				lastTick = now
				lastWallUnix = now.Unix()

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
					changed, liveUp := refreshWorkerUplinkBinding(ctx, pol, w, pub, uplinkTr, allVpnIPs)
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
							} else {
								pub.SetPhysicalUplink(uint32(liveUp.Index))
								flushWindowsDNSCache()
								if watcher != nil {
									watcher.TriggerRescan()
								}
								if healthMon != nil {
									healthMon.RecordHeal("восстановлены /32-маршруты аплинка")
								}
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
		if ctx.Err() == nil && !w.isPaused() {
			// Give Wintun handle teardown a short settle window before recreating SNC-Pool1-TUN.
			select {
			case <-ctx.Done():
				cleanup()
				return
			case <-time.After(500 * time.Millisecond):
			}
		}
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

func buildControlStatus(workers []*poolWorker, wfpMgr *wfp.Manager) ControlResponse {
	pools := make([]PoolRuntimeStatus, len(workers))
	for i, w := range workers {
		pools[i] = w.snapshot()
	}
	st, err := wfpMgr.VerifyBarriers()
	resp := ControlResponse{
		OK:    err == nil,
		Pools: pools,
		WFP:   st,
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
