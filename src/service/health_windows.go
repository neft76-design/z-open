//go:build windows

package main

import (
	"context"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/vital/snc/core"
	"github.com/vital/snc/ipc"
	"github.com/vital/snc/transports/xray"
)

const (
	healthCheckInterval    = 8 * time.Second
	healthAutoHealCooldown = 30 * time.Second
	ephemeralWarnThreshold = 12000
)

type uplinkTracker struct {
	mu     sync.RWMutex
	uplink *xray.UplinkInterface
}

func newUplinkTracker(initial *xray.UplinkInterface) *uplinkTracker {
	t := &uplinkTracker{}
	t.Set(initial)
	return t
}

func (t *uplinkTracker) Get() *xray.UplinkInterface {
	if t == nil {
		return nil
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	if t.uplink == nil {
		return nil
	}
	cp := *t.uplink
	return &cp
}

func (t *uplinkTracker) Set(u *xray.UplinkInterface) {
	if t == nil {
		return
	}
	t.mu.Lock()
	if u == nil {
		t.uplink = nil
	} else {
		cp := *u
		t.uplink = &cp
	}
	t.mu.Unlock()
}

// NetworkHealthMonitor periodically probes the physical uplink, direct DNS, bypass routes,
// Windows ephemeral port pressure, and live VPN tunnel reachability, triggering automatic
// recovery if a running tunnel stalls silently.
type NetworkHealthMonitor struct {
	pol       *core.PoolPolicy
	workers   []*poolWorker
	uplinkTr  *uplinkTracker
	allVpnIPs []string

	mu              sync.Mutex
	status          ipc.NetworkHealthStatus
	failStreak      map[string]int
	lastHealAttempt map[string]time.Time
}

func NewNetworkHealthMonitor(pol *core.PoolPolicy, workers []*poolWorker, uplinkTr *uplinkTracker, allVpnIPs []string) *NetworkHealthMonitor {
	initial := ipc.NetworkHealthStatus{
		EphemeralLimit: xray.DefaultEphemeralLimit,
		BypassRoutesOK: true,
	}
	if up := uplinkTr.Get(); up != nil {
		initial.UplinkOnline = true
		initial.UplinkName = up.Name
		initial.UplinkIfIndex = up.Index
		initial.UplinkGateway = up.GatewayIP
	}
	return &NetworkHealthMonitor{
		pol:             pol,
		workers:         workers,
		uplinkTr:        uplinkTr,
		allVpnIPs:       append([]string(nil), allVpnIPs...),
		status:          initial,
		failStreak:      make(map[string]int),
		lastHealAttempt: make(map[string]time.Time),
	}
}

func (m *NetworkHealthMonitor) RecordHeal(reason string) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.status.AutoHealCount++
	m.status.LastHealReason = strings.TrimSpace(reason)
	m.status.LastHealAt = time.Now().Format("15:04:05")
	m.mu.Unlock()
}

func (m *NetworkHealthMonitor) Snapshot() *ipc.NetworkHealthStatus {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	cp := m.status
	m.mu.Unlock()
	return &cp
}

func (m *NetworkHealthMonitor) Run(ctx context.Context) {
	select {
	case <-ctx.Done():
		return
	case <-time.After(2 * time.Second):
	}
	m.checkOnce(ctx)

	ticker := time.NewTicker(healthCheckInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.checkOnce(ctx)
		}
	}
}

func (m *NetworkHealthMonitor) checkOnce(ctx context.Context) {
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return
	}
	up, upErr := xray.DetectPhysicalUplink()
	uplinkOnline := upErr == nil && up != nil && up.Index > 0

	var uplinkName, uplinkGW string
	var uplinkIdx int
	var upTx, upRx uint64
	if uplinkOnline {
		uplinkName = up.Name
		uplinkIdx = up.Index
		uplinkGW = up.GatewayIP
		if luid, lErr := xray.LookupInterfaceLUIDByIndex(up.Index); lErr == nil {
			upTx, upRx = xray.QueryInterfaceOctets(luid)
		}
	}

	if ctx.Err() != nil {
		return
	}
	var directOK bool
	var directLatency int
	var directErrStr string
	if uplinkOnline {
		lat, dErr := xray.ProbeUDPDNSContext(ctx, "ya.ru", "77.88.8.8", 2500*time.Millisecond, up.Index, "")
		if dErr != nil && ctx.Err() == nil {
			lat, dErr = xray.ProbeUDPDNSContext(ctx, "google.com", "8.8.8.8", 2000*time.Millisecond, up.Index, "")
		}
		if ctx.Err() != nil {
			return
		}
		if dErr == nil {
			directOK = true
			directLatency = lat
		} else {
			directErrStr = dErr.Error()
		}
	} else if upErr != nil {
		directErrStr = upErr.Error()
	} else {
		directErrStr = "нет физического шлюза"
	}

	bypassOK := true
	if m.pol != nil && m.pol.SystemWideDefault && !m.pol.IsDPIDirectOnly() {
		if uplinkOnline {
			bypassOK = xray.HasBypassHostRoutes(up, m.allVpnIPs)
		} else {
			bypassOK = false
		}
	}

	tcpUsed, udpUsed := xray.CountEphemeralPorts()
	portWarn := tcpUsed >= ephemeralWarnThreshold || udpUsed >= ephemeralWarnThreshold

	m.mu.Lock()
	m.status.UplinkOnline = uplinkOnline
	m.status.UplinkName = uplinkName
	m.status.UplinkIfIndex = uplinkIdx
	m.status.UplinkGateway = uplinkGW
	m.status.UplinkTxBytes = upTx
	m.status.UplinkRxBytes = upRx
	m.status.DirectReachable = directOK
	m.status.DirectLatencyMs = directLatency
	m.status.DirectError = directErrStr
	m.status.BypassRoutesOK = bypassOK
	m.status.EphemeralTCPUsed = tcpUsed
	m.status.EphemeralUDPUsed = udpUsed
	m.status.EphemeralLimit = xray.DefaultEphemeralLimit
	m.status.PortPressureWarning = portWarn
	m.status.CheckedAt = time.Now().Format("15:04:05")
	m.mu.Unlock()

	if portWarn {
		log.Printf("health: WARN Windows ephemeral port pressure high (tcp=%d, udp=%d, limit=%d)", tcpUsed, udpUsed, xray.DefaultEphemeralLimit)
	}

	// Probe each active VPN pool tunnel through its dedicated Wintun adapter & local IP.
	for _, w := range m.workers {
		if ctx.Err() != nil {
			return
		}
		snap := w.snapshot()
		key := strings.ToLower(snap.ID)
		if !snap.Up || snap.Paused || snap.IfIndex <= 0 {
			m.mu.Lock()
			m.failStreak[key] = 0
			m.mu.Unlock()
			w.setHealth(false, false, 0, "")
			continue
		}

		lat, pErr := xray.ProbeUDPDNSContext(ctx, "one.one.one.one", "1.1.1.1", 2500*time.Millisecond, snap.IfIndex, snap.LocalIP)
		if pErr != nil && ctx.Err() == nil {
			lat, pErr = xray.ProbeTCPConnectContext(ctx, "1.1.1.1:443", 2500*time.Millisecond, snap.IfIndex, snap.LocalIP)
		}
		if ctx.Err() != nil {
			return
		}
		if pErr == nil {
			m.mu.Lock()
			wasFailing := m.failStreak[key] > 0
			m.failStreak[key] = 0
			m.mu.Unlock()
			w.setHealth(true, false, lat, "")
			if wasFailing {
				log.Printf("health: pool %s recovered (%d ms)", snap.ID, lat)
			}
			continue
		}

		m.mu.Lock()
		streak := m.failStreak[key] + 1
		m.failStreak[key] = streak
		lastHeal := m.lastHealAttempt[key]
		m.mu.Unlock()

		degraded := streak >= 2
		errMsg := redactServiceLine(pErr.Error(), m.allVpnIPs)
		w.setHealth(false, degraded, 0, errMsg)
		if streak >= 2 {
			log.Printf("health: pool %s liveness failed (streak=%d): %s", snap.ID, streak, errMsg)
		}

		if streak >= 3 && uplinkOnline && time.Since(lastHeal) >= healthAutoHealCooldown {
			m.mu.Lock()
			m.lastHealAttempt[key] = time.Now()
			m.failStreak[key] = 0
			m.mu.Unlock()

			if m.pol != nil && m.pol.SystemWideDefault && w.slot == 0 && !bypassOK {
				if rErr := xray.EnsureSystemWideBypassRoutes(up, m.allVpnIPs); rErr == nil {
					m.RecordHeal("восстановлены /32-маршруты обхода аплинка")
				}
			}
			reason := "автоперезапуск " + snap.ID + " после 3 сбоев пробы (" + errMsg + ")"
			log.Printf("health: %s", reason)
			m.RecordHeal(reason)
			w.requestRestart(reason)
		}
	}
}

func redactServiceLine(line string, ips []string) string {
	out := strings.TrimSpace(line)
	for _, ip := range ips {
		t := strings.TrimSpace(ip)
		if t != "" {
			out = strings.ReplaceAll(out, t, "<vpn-endpoint>")
		}
	}
	return out
}
