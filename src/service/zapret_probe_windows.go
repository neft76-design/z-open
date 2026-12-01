//go:build windows

package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/vital/snc/core"
	"github.com/vital/snc/ipc"
	"golang.org/x/sys/windows"
)

const wsIPUnicastIf = 31 // IP_UNICAST_IF on IPPROTO_IP (Windows ws2ipdef.h)

type probeTargetSpec struct {
	Name       string
	Host       string
	URL        string
	FreezeURL  string
}

// GetProbeStatus returns a thread-safe snapshot of the current or last strategy probe run.
func (z *ZapretManager) GetProbeStatus() *ipc.ZapretProbeStatus {
	z.probeMu.Lock()
	defer z.probeMu.Unlock()
	cp := z.probeStatus
	if len(z.probeStatus.Results) > 0 {
		cp.Results = make([]ipc.ZapretStrategyProbeResult, len(z.probeStatus.Results))
		copy(cp.Results, z.probeStatus.Results)
	}
	return &cp
}

// CancelProbe stops any in-progress strategy auto-selection cleanly.
func (z *ZapretManager) CancelProbe() {
	z.probeMu.Lock()
	cancel := z.probeCancel
	z.probeMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// StartProbe starts Flowseal strategy benchmarking strictly via the physical uplink
// (IP_UNICAST_IF = PhysIfIndex) so it works accurately even while system-wide VPN pool1 is UP.
func (z *ZapretManager) StartProbe(req ipc.ControlRequest) (*ipc.ZapretProbeStatus, error) {
	z.probeMu.Lock()
	if z.probeStatus.Running {
		st := z.probeStatus
		z.probeMu.Unlock()
		return &st, errors.New("подбор стратегий уже выполняется")
	}
	z.probeMu.Unlock()

	z.mu.Lock()
	physIdx, err := z.ensurePhysIfIndexLocked()
	installDir := z.resolveInstallDirLocked()
	prevEnabled := z.enabled
	prevStrategy := z.strategyID
	prevCustom := z.customArgs
	z.mu.Unlock()
	if err != nil {
		return nil, err
	}

	winwsExe := filepath.Join(installDir, "bin", "winws.exe")
	if _, err := os.Stat(winwsExe); err != nil {
		return nil, errors.New("компонент Zapret (Flowseal) не установлен — сначала скачайте его")
	}

	allPresets, err := core.ParseFlowsealStrategiesDir(installDir)
	if err != nil || len(allPresets) == 0 {
		return nil, fmt.Errorf("не удалось загрузить стратегии Flowseal: %v", err)
	}

	mode := strings.ToLower(strings.TrimSpace(req.ProbeMode))
	if mode == "" {
		mode = "quick"
	}

	var candidates []core.ZapretStrategyPreset
	var customOverride string
	switch mode {
	case "current":
		if strings.TrimSpace(req.CustomArgs) != "" {
			customOverride = strings.TrimSpace(req.CustomArgs)
			candidates = []core.ZapretStrategyPreset{{
				ID:      "custom",
				Name:    "Пользовательские флаги",
				Summary: "custom",
			}}
		} else {
			wantID := strings.TrimSpace(req.StrategyID)
			if wantID == "" {
				wantID = prevStrategy
			}
			for _, p := range allPresets {
				if strings.EqualFold(p.ID, wantID) {
					candidates = append(candidates, p)
					break
				}
			}
			if len(candidates) == 0 {
				candidates = append(candidates, allPresets[0])
			}
		}
	case "deep":
		candidates = allPresets
	default: // "quick"
		mode = "quick"
		for _, p := range allPresets {
			if p.QuickTier {
				candidates = append(candidates, p)
			}
		}
		if len(candidates) == 0 {
			limit := 6
			if len(allPresets) < limit {
				limit = len(allPresets)
			}
			candidates = allPresets[:limit]
		}
	}

	targets := z.buildProbeTargets(req.TestURLs)
	if len(targets) == 0 {
		return nil, errors.New("укажите хотя бы один домен в пуле DPI-Direct или тестовый URL для подбора стратегии")
	}

	ctx, cancel := context.WithCancel(context.Background())
	z.probeMu.Lock()
	z.probeCancel = cancel
	z.probeStatus = ipc.ZapretProbeStatus{
		Running:   true,
		Mode:      mode,
		Completed: 0,
		Total:     len(candidates),
		Results:   make([]ipc.ZapretStrategyProbeResult, 0, len(candidates)),
	}
	initial := z.probeStatus
	z.probeMu.Unlock()

	go z.runProbeLoop(ctx, physIdx, candidates, customOverride, targets, req.CheckFreeze16KB, req.StopOnFirstPerfect, prevEnabled, prevStrategy, prevCustom)
	return &initial, nil
}

func (z *ZapretManager) buildProbeTargets(customURLs []string) []probeTargetSpec {
	var rawItems []string
	for _, u := range customURLs {
		if t := strings.TrimSpace(u); t != "" {
			rawItems = append(rawItems, t)
		}
	}
	if len(rawItems) == 0 && z.pol != nil && z.pol.DomainRouting != nil {
		doms := z.pol.DomainRouting.CollectDomainsForTarget(core.TargetDPIDirect)
		domSet := make(map[string]bool, len(doms))
		for _, d := range doms {
			domSet[strings.ToLower(strings.TrimSpace(d))] = true
		}
		// Prioritize primary representative endpoints for built-in YouTube & Discord presets
		// before falling back to arbitrary alphabetical entries.
		if domSet["youtube.com"] || domSet["youtu.be"] || domSet["googlevideo.com"] {
			rawItems = append(rawItems, "https://www.youtube.com/generate_204", "https://i.ytimg.com/vi/dQw4w9WgXcQ/hqdefault.jpg")
		}
		if domSet["discord.com"] || domSet["discord.gg"] || domSet["discordapp.com"] {
			rawItems = append(rawItems, "https://discord.com", "https://cdn.discordapp.com")
		}
		for _, d := range doms {
			if len(rawItems) >= 6 {
				break
			}
			// Skip secondary YouTube/Discord auxiliary subdomains already covered above.
			if strings.Contains(d, "youtube") || strings.Contains(d, "ytimg") || strings.Contains(d, "googlevideo") ||
				strings.Contains(d, "ggpht") || strings.Contains(d, "gstatic") || strings.Contains(d, "discord") || d == "dis.gd" {
				continue
			}
			rawItems = append(rawItems, d)
		}
		if len(rawItems) == 0 {
			for _, d := range doms {
				rawItems = append(rawItems, d)
				if len(rawItems) >= 6 {
					break
				}
			}
		}
	}

	seenHost := make(map[string]bool)
	var out []probeTargetSpec
	addTarget := func(name, rawURL, freezeURL string) {
		u, err := url.Parse(rawURL)
		if err != nil || u.Hostname() == "" {
			return
		}
		host := strings.ToLower(u.Hostname())
		if seenHost[host] {
			return
		}
		seenHost[host] = true
		if freezeURL == "" {
			freezeURL = rawURL
		}
		out = append(out, probeTargetSpec{
			Name:      name,
			Host:      host,
			URL:       rawURL,
			FreezeURL: freezeURL,
		})
	}

	for _, item := range rawItems {
		s := strings.TrimSpace(item)
		if !strings.Contains(s, "://") {
			s = "https://" + s
		}
		u, err := url.Parse(s)
		if err != nil || u.Hostname() == "" {
			continue
		}
		host := strings.ToLower(u.Hostname())
		switch {
		case host == "youtube.com" || host == "www.youtube.com":
			addTarget("YouTube Web", "https://www.youtube.com/generate_204", "https://www.youtube.com/")
			addTarget("YouTube Media", "https://i.ytimg.com/vi/dQw4w9WgXcQ/hqdefault.jpg", "https://i.ytimg.com/vi/dQw4w9WgXcQ/hqdefault.jpg")
		case host == "ytimg.com" || host == "i.ytimg.com":
			addTarget("YouTube Media", "https://i.ytimg.com/vi/dQw4w9WgXcQ/hqdefault.jpg", "https://i.ytimg.com/vi/dQw4w9WgXcQ/hqdefault.jpg")
		case host == "googlevideo.com":
			addTarget("GoogleVideo", "https://redirector.googlevideo.com/", "https://redirector.googlevideo.com/")
		default:
			addTarget(host, s, s)
		}
		if len(out) >= 6 {
			break
		}
	}
	return out
}

func (z *ZapretManager) runProbeLoop(
	ctx context.Context,
	physIdx int,
	candidates []core.ZapretStrategyPreset,
	customOverride string,
	targets []probeTargetSpec,
	checkFreeze bool,
	stopOnFirstPerfect bool,
	prevEnabled bool,
	prevStrategy string,
	prevCustom string,
) {
	defer func() {
		z.mu.Lock()
		z.probing = false
		if prevEnabled {
			_ = z.startLocked(prevStrategy, prevCustom, nil)
		} else {
			z.stopWinwsLocked(true)
		}
		z.mu.Unlock()

		z.probeMu.Lock()
		z.probeStatus.Running = false
		z.probeStatus.CurrentStrategy = ""
		z.probeStatus.FinishedAt = time.Now().Format(time.RFC3339)
		z.probeCancel = nil
		z.probeMu.Unlock()
	}()

	// Build temporary hostlist covering all probed target hosts (and parent domains).
	probeHostsMap := make(map[string]bool)
	for _, t := range targets {
		probeHostsMap[t.Host] = true
		parts := strings.Split(t.Host, ".")
		if len(parts) >= 2 {
			probeHostsMap[strings.Join(parts[len(parts)-2:], ".")] = true
		}
	}
	if z.pol != nil && z.pol.DomainRouting != nil {
		for _, d := range z.pol.DomainRouting.CollectDomainsForTarget(core.TargetDPIDirect) {
			probeHostsMap[d] = true
		}
	}
	var probeHosts []string
	for h := range probeHostsMap {
		probeHosts = append(probeHosts, h)
	}
	sort.Strings(probeHosts)

	z.mu.Lock()
	z.probing = true
	z.mu.Unlock()

	results := make([]ipc.ZapretStrategyProbeResult, 0, len(candidates))

	for i, cand := range candidates {
		if ctx.Err() != nil {
			z.probeMu.Lock()
			z.probeStatus.Error = "подбор остановлен пользователем"
			z.probeMu.Unlock()
			break
		}

		z.probeMu.Lock()
		z.probeStatus.CurrentStrategy = cand.Name
		z.probeMu.Unlock()

		z.mu.Lock()
		startErr := z.startLocked(cand.ID, customOverride, probeHosts)
		z.mu.Unlock()

		rec := ipc.ZapretStrategyProbeResult{
			StrategyID:   cand.ID,
			StrategyName: cand.Name,
			Summary:      cand.Summary,
			QuickTier:    cand.QuickTier,
			TotalTargets: len(targets),
			MaxScore:     len(targets) * 2,
		}
		if checkFreeze {
			rec.MaxScore = len(targets) * 3
		}

		if startErr != nil {
			rec.Error = startErr.Error()
			rec.Verdict = "failed"
		} else {
			// Give WinDivert ~400ms to finish settling before parallel probes.
			select {
			case <-ctx.Done():
			case <-time.After(400 * time.Millisecond):
			}
			if ctx.Err() == nil {
				targetRes := runDirectTargetProbes(ctx, physIdx, targets, checkFreeze)
				rec.Targets = targetRes
				var sumLat, latCnt int
				for _, tr := range targetRes {
					if tr.TLS12OK {
						rec.Score++
					}
					if tr.TLS13OK {
						rec.Score++
					}
					if checkFreeze && !tr.Freeze16KB && (tr.TLS12OK || tr.TLS13OK) {
						rec.Score++
					}
					if tr.Freeze16KB {
						rec.FreezeDetected = true
					}
					if tr.Status == "ok" {
						rec.PassedTargets++
					}
					if tr.LatencyMs > 0 {
						sumLat += tr.LatencyMs
						latCnt++
					}
				}
				if latCnt > 0 {
					rec.AvgLatencyMs = sumLat / latCnt
				}
				switch {
				case rec.PassedTargets == rec.TotalTargets && !rec.FreezeDetected && rec.TotalTargets > 0:
					rec.Verdict = "ok"
				case rec.PassedTargets > 0 || rec.Score > 0:
					rec.Verdict = "partial"
				default:
					rec.Verdict = "failed"
				}
			}
		}

		results = append(results, rec)
		ranked, bestID, bestName := rankProbeResults(results)

		z.probeMu.Lock()
		z.probeStatus.Completed = i + 1
		z.probeStatus.Results = ranked
		z.probeStatus.RecommendedID = bestID
		z.probeStatus.RecommendedName = bestName
		z.probeMu.Unlock()

		log.Printf("DPI-Direct probe [%d/%d] %s: passed=%d/%d score=%d/%d freeze=%v avg=%dms",
			i+1, len(candidates), cand.ID, rec.PassedTargets, rec.TotalTargets, rec.Score, rec.MaxScore, rec.FreezeDetected, rec.AvgLatencyMs)

		if stopOnFirstPerfect && rec.PassedTargets == rec.TotalTargets && !rec.FreezeDetected && rec.TotalTargets > 0 {
			break
		}
	}
}

func rankProbeResults(in []ipc.ZapretStrategyProbeResult) (ranked []ipc.ZapretStrategyProbeResult, bestID, bestName string) {
	ranked = make([]ipc.ZapretStrategyProbeResult, len(in))
	copy(ranked, in)
	for i := range ranked {
		if ranked[i].Verdict == "recommended" {
			ranked[i].Verdict = "ok"
		}
	}
	sort.SliceStable(ranked, func(i, j int) bool {
		a, b := ranked[i], ranked[j]
		if a.PassedTargets != b.PassedTargets {
			return a.PassedTargets > b.PassedTargets
		}
		if a.FreezeDetected != b.FreezeDetected {
			return !a.FreezeDetected
		}
		if a.Score != b.Score {
			return a.Score > b.Score
		}
		if a.AvgLatencyMs > 0 && b.AvgLatencyMs > 0 && a.AvgLatencyMs != b.AvgLatencyMs {
			return a.AvgLatencyMs < b.AvgLatencyMs
		}
		return a.QuickTier && !b.QuickTier
	})
	if len(ranked) > 0 && ranked[0].PassedTargets > 0 && !ranked[0].FreezeDetected {
		ranked[0].Verdict = "recommended"
		bestID = ranked[0].StrategyID
		bestName = ranked[0].StrategyName
	} else if len(ranked) > 0 && ranked[0].Score > 0 {
		bestID = ranked[0].StrategyID
		bestName = ranked[0].StrategyName
	}
	return ranked, bestID, bestName
}

func runDirectTargetProbes(ctx context.Context, physIdx int, targets []probeTargetSpec, checkFreeze bool) []ipc.ZapretTargetProbeResult {
	out := make([]ipc.ZapretTargetProbeResult, len(targets))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 6)
	for i, t := range targets {
		wg.Add(1)
		go func(idx int, spec probeTargetSpec) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			out[idx] = probeSingleTargetDirect(ctx, physIdx, spec, checkFreeze)
		}(i, t)
	}
	wg.Wait()
	return out
}

func makePhysicalUplinkDialer(physIdx int, timeout time.Duration) *net.Dialer {
	ifNet := htonlUint32(uint32(physIdx))
	return &net.Dialer{
		Timeout: timeout,
		Control: func(network, address string, c syscall.RawConn) error {
			var sockErr error
			if err := c.Control(func(fd uintptr) {
				sockErr = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, wsIPUnicastIf, int(ifNet))
			}); err != nil {
				return err
			}
			return sockErr
		},
	}
}

func htonlUint32(v uint32) uint32 {
	return ((v & 0x000000FF) << 24) |
		((v & 0x0000FF00) << 8) |
		((v & 0x00FF0000) >> 8) |
		((v & 0xFF000000) >> 24)
}

func probeSingleTargetDirect(ctx context.Context, physIdx int, spec probeTargetSpec, checkFreeze bool) ipc.ZapretTargetProbeResult {
	res := ipc.ZapretTargetProbeResult{
		Name: spec.Name,
		URL:  spec.URL,
	}

	probeTLS := func(minVer, maxVer uint16) (ok bool, sslErr bool, latMs int, errMsg string) {
		pCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
		defer cancel()
		dialer := makePhysicalUplinkDialer(physIdx, 2500*time.Millisecond)
		tr := &http.Transport{
			DisableKeepAlives: true,
			DialContext: func(c context.Context, network, addr string) (net.Conn, error) {
				return dialer.DialContext(c, "tcp4", addr)
			},
			TLSClientConfig: &tls.Config{
				MinVersion: minVer,
				MaxVersion: maxVer,
			},
			TLSHandshakeTimeout: 3 * time.Second,
		}
		defer tr.CloseIdleConnections()
		client := &http.Client{
			Transport: tr,
			Timeout:   4 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
		req, err := http.NewRequestWithContext(pCtx, http.MethodGet, spec.URL, nil)
		if err != nil {
			return false, false, 0, err.Error()
		}
		req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64)")
		start := time.Now()
		resp, err := client.Do(req)
		elapsed := int(time.Since(start).Milliseconds())
		if err != nil {
			low := strings.ToLower(err.Error())
			isSSL := strings.Contains(low, "certificate") || strings.Contains(low, "x509")
			return false, isSSL, elapsed, err.Error()
		}
		defer resp.Body.Close()
		_, _ = io.CopyN(io.Discard, resp.Body, 4096)
		return resp.StatusCode >= 200 && resp.StatusCode < 500, false, elapsed, fmt.Sprintf("HTTP %d", resp.StatusCode)
	}

	ok12, ssl12, lat12, msg12 := probeTLS(tls.VersionTLS12, tls.VersionTLS12)
	ok13, ssl13, lat13, msg13 := probeTLS(tls.VersionTLS13, tls.VersionTLS13)
	res.TLS12OK = ok12
	res.TLS13OK = ok13
	if ok13 && lat13 > 0 {
		res.LatencyMs = lat13
	} else if ok12 && lat12 > 0 {
		res.LatencyMs = lat12
	}

	if checkFreeze && (ok12 || ok13) {
		freeze, fDetail := probeFreeze16KBDirect(ctx, physIdx, spec.FreezeURL)
		res.Freeze16KB = freeze
		if freeze {
			res.Detail = fDetail
		}
	}

	switch {
	case (ssl12 || ssl13) && !ok12 && !ok13:
		res.Status = "ssl"
		res.Detail = "подмена сертификата/DNS"
	case res.Freeze16KB:
		res.Status = "freeze"
		if res.Detail == "" {
			res.Detail = "зависание после 16-20 КБ"
		}
	case ok12 && ok13:
		res.Status = "ok"
		res.Detail = msg13
	case ok12 || ok13:
		res.Status = "ok"
		if ok13 {
			res.Detail = "TLS 1.3 " + msg13
		} else {
			res.Detail = "TLS 1.2 " + msg12
		}
	default:
		res.Status = "error"
		if msg13 != "" {
			res.Detail = msg13
		} else {
			res.Detail = msg12
		}
	}
	return res
}

// probeFreeze16KBDirect fetches up to 64 KB over physical uplink to detect Russian TSPU 16-20 KB stalls.
func probeFreeze16KBDirect(ctx context.Context, physIdx int, targetURL string) (frozen bool, detail string) {
	pCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	dialer := makePhysicalUplinkDialer(physIdx, 2500*time.Millisecond)
	tr := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(c context.Context, network, addr string) (net.Conn, error) {
			return dialer.DialContext(c, "tcp4", addr)
		},
		TLSHandshakeTimeout: 3 * time.Second,
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 5 * time.Second}
	req, err := http.NewRequestWithContext(pCtx, http.MethodGet, targetURL, nil)
	if err != nil {
		return false, ""
	}
	req.Header.Set("Range", "bytes=0-65535")
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64)")
	resp, err := client.Do(req)
	if err != nil {
		return true, "обрыв при чтении потока (16-20 КБ)"
	}
	defer resp.Body.Close()

	var total int64
	buf := make([]byte, 8192)
	for total < 65536 {
		n, rErr := resp.Body.Read(buf)
		total += int64(n)
		if rErr == io.EOF {
			break
		}
		if rErr != nil {
			// Timeout/reset mid-stream after partial transfer is the classic 16-20 KB DPI freeze signature.
			if total >= 8192 && total < 32768 {
				return true, fmt.Sprintf("зависание на %.1f КБ", float64(total)/1024.0)
			}
			return true, "обрыв потока при загрузке >16 КБ"
		}
	}
	return false, fmt.Sprintf("OK (%.1f КБ)", float64(total)/1024.0)
}
