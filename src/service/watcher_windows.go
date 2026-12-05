//go:build windows

package main

import (
	"context"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"github.com/vital/snc/core"
	"github.com/vital/snc/drivers/wfp"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"
)

var procGetProcessMitigationPolicy = kernel32.NewProc("GetProcessMitigationPolicy")

// ProcessWatcher monitors running processes and configured VPN pool services
// across all configured pools, plus dynamic Russian White List preset rules
// (by exe name & offline Authenticode/PE publisher), publishing per-PID shared-memory
// config, dynamically updating WFP, and injecting snc-env-guard DLL automatically.
type ProcessWatcher struct {
	pol          *core.PoolPolicy
	dllPath      string
	pub          *SharedStatePublisher
	wfpMgr       *wfp.Manager
	peCache      *PEIdentityCache
	appToSlot    map[string]int
	pool2Apps    map[string]bool
	poolSlotByID map[string]int
	svcToSlot    map[string]int

	attached map[uint32]bool
	failures map[uint32]int
}

type watchTarget struct {
	mode uint32
	slot int
}

func NewProcessWatcher(pol *core.PoolPolicy, dllPath string, pub *SharedStatePublisher, wfpMgr *wfp.Manager) *ProcessWatcher {
	appSlot := make(map[string]int)
	svcSlot := make(map[string]int)
	slotByID := make(map[string]int)
	for slot, pool := range pol.AllVpnPools() {
		slotByID[strings.ToLower(strings.TrimSpace(pool.ID))] = slot
		for _, a := range pool.Apps {
			norm := strings.ToLower(filepath.Clean(strings.TrimSpace(a)))
			if norm != "" {
				appSlot[norm] = slot
			}
		}
		for _, s := range pool.Services {
			if pol.SystemWideDefault && slot == 0 {
				continue
			}
			if t := strings.TrimSpace(s); t != "" {
				svcSlot[t] = slot
			}
		}
	}
	effDirect := pol.EffectiveDirectApps()
	p2 := make(map[string]bool, len(effDirect))
	for _, a := range effDirect {
		p2[strings.ToLower(filepath.Clean(strings.TrimSpace(a)))] = true
	}
	return &ProcessWatcher{
		pol:          pol,
		dllPath:      dllPath,
		pub:          pub,
		wfpMgr:       wfpMgr,
		peCache:      NewPEIdentityCache(),
		appToSlot:    appSlot,
		pool2Apps:    p2,
		poolSlotByID: slotByID,
		svcToSlot:    svcSlot,
		attached:     make(map[uint32]bool),
		failures:     make(map[uint32]int),
	}
}

// Run monitors real-time ETW ProcessStart events (plus periodic fallback sweep for SCM & exit cleanup)
// until ctx is canceled.
func (w *ProcessWatcher) Run(ctx context.Context) {
	if _, err := os.Stat(w.dllPath); err != nil {
		log.Printf("watcher: shield DLL missing at %s (%v); auto-attach disabled", w.dllPath, err)
		<-ctx.Done()
		return
	}

	w.scanOnce()
	pidCh, etwActive := startProcessStartETW(ctx)
	sweepInterval := 250 * time.Millisecond
	if etwActive {
		sweepInterval = 1000 * time.Millisecond
	}
	ticker := time.NewTicker(sweepInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case pid := <-pidCh:
			w.handleNewPID(pid)
		case <-ticker.C:
			w.scanOnce()
		}
	}
}

func (w *ProcessWatcher) classifyImagePath(imgPath string) (watchTarget, bool, core.DynamicAppMatchResult) {
	norm := strings.ToLower(filepath.Clean(strings.TrimSpace(imgPath)))
	if norm == "" {
		return watchTarget{}, false, core.DynamicAppMatchResult{}
	}
	// 1. Explicit user assignment ALWAYS takes top priority.
	if slot, inPool := w.appToSlot[norm]; inPool {
		// In Global mode (SystemWideDefault), pool1 already owns default routes & OS DNS and kernel WFP
		// governs explicit Pool1Apps fail-closed; injecting MODE_POOL1 hooks is unnecessary and lets any
		// previously injected DLL cleanly drop to MODE_NONE passthrough.
		if w.pol.SystemWideDefault && slot == 0 {
			return watchTarget{}, false, core.DynamicAppMatchResult{}
		}
		return watchTarget{mode: shmModePool1, slot: slot}, true, core.DynamicAppMatchResult{}
	}
	if w.pool2Apps[norm] {
		return watchTarget{mode: shmModePool2, slot: 0}, true, core.DynamicAppMatchResult{}
	}

	// 2. Dynamic built-in Russian White List preset rules (path-independent, portable, installers).
	if w.pol.DynamicAppPreset != nil && w.pol.DynamicAppPreset.Enabled {
		id := w.peCache.Lookup(imgPath)
		m := w.pol.DynamicAppPreset.Match(imgPath, id.CompanyName, id.ProductName, id.SignerCN)
		if m.Matched {
			if m.Target == "direct" {
				return watchTarget{mode: shmModePool2, slot: 0}, true, m
			}
			if slot, ok := w.poolSlotByID[m.Target]; ok {
				return watchTarget{mode: shmModePool1, slot: slot}, true, m
			}
		}
	}

	// 3. Dynamic DPI-Direct preset apps (Discord, YouTube desktop clients) when Zapret is active.
	if w.pol.HasZapretActive() && w.pol.Zapret.AppPreset != nil && w.pol.Zapret.AppPreset.Enabled {
		id := w.peCache.Lookup(imgPath)
		m := w.pol.Zapret.AppPreset.Match(imgPath, id.CompanyName, id.ProductName, id.SignerCN)
		if m.Matched {
			m.Target = "direct"
			return watchTarget{mode: shmModePool2, slot: 0}, true, m
		}
	}
	return watchTarget{}, false, core.DynamicAppMatchResult{}
}

func (w *ProcessWatcher) handleNewPID(pid uint32) {
	if pid <= 4 || w.attached[pid] || w.failures[pid] >= 3 {
		return
	}
	imgPath, ok := queryProcessImagePath(pid)
	if !ok {
		return
	}
	tgt, matched, dynMatch := w.classifyImagePath(imgPath)
	if !matched {
		return
	}
	if dynMatch.Matched && w.wfpMgr != nil {
		if err := w.wfpMgr.AddDynamicAppToPool(w.pol, dynMatch.Target, imgPath); err != nil {
			log.Printf("watcher: dynamic WFP update for %s failed: %v", filepath.Base(imgPath), err)
		}
	}
	w.attachTarget(pid, tgt, imgPath, dynMatch)
}

func (w *ProcessWatcher) attachTarget(pid uint32, tgt watchTarget, imgPath string, dynMatch core.DynamicAppMatchResult) {
	if w.attached[pid] || w.failures[pid] >= 3 {
		return
	}
	if blocked, reason := processHasBlockingMitigations(pid); blocked {
		log.Printf("watcher: skip pid=%d (mitigation=%s; kernel WFP remains active)", pid, reason)
		w.attached[pid] = true
		return
	}
	loaded, stale := checkShieldModuleState(pid, w.dllPath)
	if err := w.pub.PublishPidPoolConfig(pid, tgt.mode, tgt.slot); err != nil {
		w.failures[pid]++
		if w.failures[pid] == 1 {
			log.Printf("watcher: PublishPidPoolConfig(pid=%d) failed: %v", pid, err)
		}
		return
	}
	if loaded && stale {
		log.Printf("watcher: WARN pid=%d holds stale snc-env-guard DLL in memory (restart application required)", pid)
		w.attached[pid] = true
		delete(w.failures, pid)
		return
	}
	if !loaded {
		if err := InjectProcessByPID(pid, w.dllPath); err != nil {
			w.failures[pid]++
			log.Printf("watcher: inject pid=%d (mode=%d, slot=%d) attempt=%d failed: %v", pid, tgt.mode, tgt.slot, w.failures[pid], err)
			return
		}
	}
	if dynMatch.Matched {
		log.Printf("watcher: dynamic preset matched %s (rule=%s via=%s -> %s, pid=%d)", filepath.Base(imgPath), dynMatch.RuleID, dynMatch.MatchedBy, dynMatch.Target, pid)
	} else {
		log.Printf("watcher: attached pid=%d (mode=%d, slot=%d)", pid, tgt.mode, tgt.slot)
	}
	w.attached[pid] = true
	delete(w.failures, pid)
}

func (w *ProcessWatcher) scanOnce() {
	seen := make(map[uint32]bool)
	targets := make(map[uint32]watchTarget)
	dynMatches := make(map[uint32]core.DynamicAppMatchResult)
	imgPaths := make(map[uint32]string)

	// 1. Check VPN pool services via SCM (handles Service-SID isolated services even on custom hosts).
	if len(w.svcToSlot) > 0 {
		if m, err := mgr.Connect(); err == nil {
			for svcName, slot := range w.svcToSlot {
				s, err := m.OpenService(svcName)
				if err != nil {
					continue
				}
				var ssp windows.SERVICE_STATUS_PROCESS
				var needed uint32
				qErr := windows.QueryServiceStatusEx(
					s.Handle,
					windows.SC_STATUS_PROCESS_INFO,
					(*byte)(unsafe.Pointer(&ssp)),
					uint32(unsafe.Sizeof(ssp)),
					&needed,
				)
				_ = s.Close()
				if qErr == nil && ssp.ProcessId > 4 {
					seen[ssp.ProcessId] = true
					targets[ssp.ProcessId] = watchTarget{mode: shmModePool1, slot: slot}
				}
			}
			_ = m.Disconnect()
		}
	}

	// 2. Scan running processes matching explicit pools, Direct Pool2Apps, DynamicAppPreset, or Zapret AppPreset.
	hasDyn := (w.pol.DynamicAppPreset != nil && w.pol.DynamicAppPreset.Enabled) ||
		(w.pol.HasZapretActive() && w.pol.Zapret.AppPreset != nil && w.pol.Zapret.AppPreset.Enabled)
	if len(w.appToSlot) > 0 || len(w.pool2Apps) > 0 || hasDyn {
		snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
		if err == nil {
			var pe windows.ProcessEntry32
			pe.Size = uint32(unsafe.Sizeof(pe))
			if windows.Process32First(snap, &pe) == nil {
				for {
					pid := pe.ProcessID
					if pid > 4 {
						if imgPath, ok := queryProcessImagePath(pid); ok {
							if tgt, matched, dm := w.classifyImagePath(imgPath); matched {
								seen[pid] = true
								if _, alreadyVpn := targets[pid]; !alreadyVpn {
									targets[pid] = tgt
									imgPaths[pid] = imgPath
									if dm.Matched {
										dynMatches[pid] = dm
									}
								}
							}
						}
					}
					if windows.Process32Next(snap, &pe) != nil {
						break
					}
				}
			}
			_ = windows.CloseHandle(snap)
		}
	}

	// 3. Attach to newly discovered VPN Pool, Direct Pool, or Dynamic Preset processes & services
	// (and ensure dynamic WFP rules are applied even if the first discovery raced TUN startup).
	for pid, tgt := range targets {
		dm := dynMatches[pid]
		if dm.Matched && w.wfpMgr != nil {
			if err := w.wfpMgr.AddDynamicAppToPool(w.pol, dm.Target, imgPaths[pid]); err != nil {
				log.Printf("watcher: dynamic WFP update for %s failed: %v", filepath.Base(imgPaths[pid]), err)
			}
		}
		if w.attached[pid] || w.failures[pid] >= 3 {
			continue
		}
		w.attachTarget(pid, tgt, imgPaths[pid], dm)
	}

	// 4. Clean up shared memory entries for exited processes.
	for pid := range w.attached {
		if !seen[pid] {
			delete(w.attached, pid)
			w.pub.RemovePidConfig(pid)
		}
	}
	for pid := range w.failures {
		if !seen[pid] {
			delete(w.failures, pid)
			w.pub.RemovePidConfig(pid)
		}
	}
}

func queryProcessImagePath(pid uint32) (string, bool) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "", false
	}
	defer windows.CloseHandle(h)

	buf := make([]uint16, windows.MAX_PATH*2)
	sz := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &sz); err != nil || sz == 0 {
		return "", false
	}
	return windows.UTF16ToString(buf[:sz]), true
}

func processHasBlockingMitigations(pid uint32) (bool, string) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return false, ""
	}
	defer windows.CloseHandle(h)

	var dynFlags uint32
	if r1, _, _ := procGetProcessMitigationPolicy.Call(uintptr(h), 2 /* ProcessDynamicCodePolicy */, uintptr(unsafe.Pointer(&dynFlags)), uintptr(unsafe.Sizeof(dynFlags))); r1 != 0 {
		if dynFlags&0x1 != 0 {
			return true, "acg"
		}
	}
	var sigFlags uint32
	if r1, _, _ := procGetProcessMitigationPolicy.Call(uintptr(h), 8 /* ProcessSignaturePolicy */, uintptr(unsafe.Pointer(&sigFlags)), uintptr(unsafe.Sizeof(sigFlags))); r1 != 0 {
		if sigFlags&0x1 != 0 {
			return true, "cig"
		}
	}
	return false, ""
}
