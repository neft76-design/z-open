//go:build windows

package main

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/vital/snc/core"
	"github.com/vital/snc/ipc"
)

const (
	defaultFlowsealReleaseAPI = "https://api.github.com/repos/Flowseal/zapret-discord-youtube/releases/latest"
	zapretVersionFileName     = "version.json"
)

// ZapretComponentMeta persists installed Flowseal release metadata inside <dataDir>\zapret\version.json.
type ZapretComponentMeta struct {
	Version         string `json:"version"`
	ReleaseName     string `json:"release_name,omitempty"`
	PublishedAt     string `json:"published_at,omitempty"`
	InstalledAt     string `json:"installed_at"`
	ArchiveSHA256   string `json:"archive_sha256,omitempty"`
	AssetName       string `json:"asset_name,omitempty"`
	StrategiesCount int    `json:"strategies_count"`
}

// ZapretUpdateInfo describes the result of checking GitHub Releases for Flowseal/zapret-discord-youtube.
type ZapretUpdateInfo struct {
	Checked         bool   `json:"checked"`
	CheckedAt       string `json:"checked_at,omitempty"`
	CurrentVersion  string `json:"current_version,omitempty"`
	LatestVersion   string `json:"latest_version,omitempty"`
	UpdateAvailable bool   `json:"update_available"`
	ReleaseURL      string `json:"release_url,omitempty"`
	PublishedAt     string `json:"published_at,omitempty"`
	ReleaseNotes    string `json:"release_notes,omitempty"`
	DownloadURL     string `json:"download_url,omitempty"`
	AssetName       string `json:"asset_name,omitempty"`
	AssetSize       int64  `json:"asset_size,omitempty"`
	Error           string `json:"error,omitempty"`
}

// ZapretPresetAppView shows an auto-detected desktop app belonging to a built-in DPI-Direct preset (e.g. Discord.exe).
type ZapretPresetAppView struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	ExeNames  []string `json:"exe_names"`
	Installed bool     `json:"installed"`
	ExePath   string   `json:"exe_path,omitempty"`
}

// ZapretPresetCard summarizes a built-in DPI-Direct service preset (YouTube / Discord) for the UI.
type ZapretPresetCard struct {
	ID          string                `json:"id"`
	Name        string                `json:"name"`
	Description string                `json:"description"`
	Enabled     bool                  `json:"enabled"`
	Target      string                `json:"target"`
	DomainCount int                   `json:"domain_count"`
	Domains     []string              `json:"domains"`
	VoiceUDP    bool                  `json:"voice_udp"`
	Apps        []ZapretPresetAppView `json:"apps"`
}

// ZapretClientState is exposed to the React UI as part of DashboardState.
type ZapretClientState struct {
	Installed        bool                        `json:"installed"`
	InstallDir       string                      `json:"install_dir"`
	InstalledVersion string                      `json:"installed_version,omitempty"`
	InstalledAt      string                      `json:"installed_at,omitempty"`
	Enabled          bool                        `json:"enabled"`
	StrategyID       string                      `json:"strategy_id,omitempty"`
	CustomArgs       string                      `json:"custom_args,omitempty"`
	CheckFreeze16KB  bool                        `json:"check_freeze_16kb"`
	AutoApplyBest    bool                        `json:"auto_apply_best"`
	Apps             []string                    `json:"apps"`
	Domains          []string                    `json:"domains"`
	Presets          []ZapretPresetCard          `json:"presets"`
	ProbeTestURLs    []string                    `json:"probe_test_urls"`
	Strategies       []core.ZapretStrategyPreset `json:"strategies"`
	Downloading      bool                        `json:"downloading"`
	DownloadStage    string                      `json:"download_stage,omitempty"`
	Update           ZapretUpdateInfo            `json:"update"`
	Runtime          *ipc.ZapretRuntimeStatus    `json:"runtime,omitempty"`
	Probe            *ipc.ZapretProbeStatus      `json:"probe,omitempty"`
}

type ghReleaseAsset struct {
	Name               string `json:"name"`
	Size               int64  `json:"size"`
	BrowserDownloadURL string `json:"browser_download_url"`
}

type ghLatestRelease struct {
	TagName     string           `json:"tag_name"`
	Name        string           `json:"name"`
	HTMLURL     string           `json:"html_url"`
	PublishedAt string           `json:"published_at"`
	Body        string           `json:"body"`
	ZipballURL  string           `json:"zipball_url"`
	Assets      []ghReleaseAsset `json:"assets"`
}

func (a *NexusApp) zapretDir() string {
	return filepath.Join(a.dataDir, "zapret")
}

func (a *NexusApp) zapretAPIURL() string {
	if strings.TrimSpace(a.zapretReleaseAPI) != "" {
		return a.zapretReleaseAPI
	}
	return defaultFlowsealReleaseAPI
}

func (a *NexusApp) readZapretMeta() (ZapretComponentMeta, bool) {
	dir := a.zapretDir()
	if _, _, ok := core.ResolveWinwsBinary(dir); !ok {
		return ZapretComponentMeta{}, false
	}
	divert := filepath.Join(dir, "bin", "WinDivert64.sys")
	if _, err := os.Stat(divert); err != nil {
		return ZapretComponentMeta{}, false
	}
	var meta ZapretComponentMeta
	if raw, err := os.ReadFile(filepath.Join(dir, zapretVersionFileName)); err == nil {
		_ = json.Unmarshal(raw, &meta)
	}
	return meta, true
}

func (a *NexusApp) buildZapretClientState(snap VaultData, ctl *ipc.ControlResponse) ZapretClientState {
	zcfg := snap.EnsureZapretConfig()
	dir := a.zapretDir()
	meta, installed := a.readZapretMeta()

	var strategies []core.ZapretStrategyPreset
	if installed {
		if parsed, err := core.ParseFlowsealStrategiesDir(dir); err == nil {
			strategies = parsed
		}
	}
	if strategies == nil {
		strategies = []core.ZapretStrategyPreset{}
	}

	var domains []string
	if snap.DomainRouting != nil {
		domains = snap.DomainRouting.CollectDomainsForTarget(core.TargetDPIDirect)
	}
	if domains == nil {
		domains = []string{}
	}

	a.zapretMu.Lock()
	upd := a.zapretUpdate
	downloading := a.zapretDownloading
	stage := a.zapretDownloadStage
	a.zapretMu.Unlock()

	upd.CurrentVersion = meta.Version
	if installed && upd.LatestVersion != "" && upd.Error == "" {
		upd.UpdateAvailable = isNewerSemver(upd.LatestVersion, meta.Version)
	} else if !installed {
		upd.UpdateAvailable = false
	}

	st := ZapretClientState{
		Installed:        installed,
		InstallDir:       dir,
		InstalledVersion: meta.Version,
		InstalledAt:      meta.InstalledAt,
		Enabled:          zcfg.Enabled,
		StrategyID:       zcfg.StrategyID,
		CustomArgs:       zcfg.CustomArgs,
		CheckFreeze16KB:  zcfg.CheckFreeze16KB,
		AutoApplyBest:    zcfg.AutoApplyBest,
		Apps:             append([]string(nil), zcfg.Apps...),
		Domains:          domains,
		Presets:          a.buildZapretPresetCards(snap),
		ProbeTestURLs:    append([]string(nil), zcfg.ProbeTestURLs...),
		Strategies:       strategies,
		Downloading:      downloading,
		DownloadStage:    stage,
		Update:           upd,
	}
	if ctl != nil {
		st.Runtime = ctl.Zapret
		st.Probe = ctl.ZapretProbe
	}
	return st
}

func (a *NexusApp) getDetectedZapretApps(force bool) map[string]string {
	a.zapretMu.Lock()
	if a.zapretAppsInit && !force {
		cp := make(map[string]string, len(a.zapretDetectedApps))
		for k, v := range a.zapretDetectedApps {
			cp[k] = v
		}
		a.zapretMu.Unlock()
		return cp
	}
	a.zapretMu.Unlock()

	cands := append(ListRunningApps(), ListInstalledApps()...)
	rules := core.DefaultZapretAppRules(true, true)
	det := make(map[string]string)
	for _, r := range rules {
		for _, c := range cands {
			base := strings.ToLower(filepath.Base(strings.TrimSpace(c.ExePath)))
			for _, want := range r.ExeNames {
				if base == strings.ToLower(want) {
					det[r.ID] = filepath.Clean(c.ExePath)
					break
				}
			}
			if det[r.ID] != "" {
				break
			}
		}
	}
	// Also check standard %LOCALAPPDATA%\Discord\app-*\Discord.exe in case Discord is not running or in registry.
	if det["dpi-app-discord"] == "" {
		if localApp := os.Getenv("LOCALAPPDATA"); localApp != "" {
			for _, pair := range []struct {
				dir string
				exe string
			}{
				{"Discord", "Discord.exe"},
				{"DiscordPTB", "DiscordPTB.exe"},
				{"DiscordCanary", "DiscordCanary.exe"},
			} {
				matches, _ := filepath.Glob(filepath.Join(localApp, pair.dir, "app-*", pair.exe))
				if len(matches) > 0 {
					det["dpi-app-discord"] = filepath.Clean(matches[len(matches)-1])
					break
				}
			}
		}
	}

	a.zapretMu.Lock()
	a.zapretDetectedApps = det
	a.zapretAppsInit = true
	cp := make(map[string]string, len(det))
	for k, v := range det {
		cp[k] = v
	}
	a.zapretMu.Unlock()
	return cp
}

func (a *NexusApp) buildZapretPresetCards(snap VaultData) []ZapretPresetCard {
	det := a.getDetectedZapretApps(false)
	findGroup := func(id string, fallback func() core.DomainGroup) core.DomainGroup {
		if snap.DomainRouting != nil {
			for _, g := range snap.DomainRouting.Groups {
				if strings.EqualFold(g.ID, id) {
					return g
				}
			}
		}
		return fallback()
	}
	buildAppViews := func(rules []core.DynamicAppRule) []ZapretPresetAppView {
		out := make([]ZapretPresetAppView, 0, len(rules))
		for _, r := range rules {
			p := det[r.ID]
			out = append(out, ZapretPresetAppView{
				ID:        r.ID,
				Name:      r.Name,
				ExeNames:  append([]string(nil), r.ExeNames...),
				Installed: p != "",
				ExePath:   p,
			})
		}
		return out
	}

	ytG := findGroup(core.BuiltInDPIYouTubeGroupID, core.DefaultDPIYouTubeGroup)
	dcG := findGroup(core.BuiltInDPIDiscordGroupID, core.DefaultDPIDiscordGroup)

	return []ZapretPresetCard{
		{
			ID:          ytG.ID,
			Name:        ytG.Name,
			Description: ytG.Description,
			Enabled:     ytG.Enabled && strings.EqualFold(ytG.Target, core.TargetDPIDirect),
			Target:      ytG.Target,
			DomainCount: len(ytG.Domains),
			Domains:     append([]string(nil), ytG.Domains...),
			VoiceUDP:    false,
			Apps:        buildAppViews(core.DefaultZapretAppRules(true, false)),
		},
		{
			ID:          dcG.ID,
			Name:        dcG.Name,
			Description: dcG.Description,
			Enabled:     dcG.Enabled && strings.EqualFold(dcG.Target, core.TargetDPIDirect),
			Target:      dcG.Target,
			DomainCount: len(dcG.Domains),
			Domains:     append([]string(nil), dcG.Domains...),
			VoiceUDP:    true,
			Apps:        buildAppViews(core.DefaultZapretAppRules(false, true)),
		},
	}
}

// ResetZapretPreset restores a built-in DPI-Direct preset (dpi-youtube or dpi-discord) to its full default domain list.
func (a *NexusApp) ResetZapretPreset(groupID string) (DashboardState, error) {
	a.vault.mu.Lock()
	if a.vault.data.DomainRouting == nil {
		a.vault.data.DomainRouting = core.DefaultDomainRouting()
	}
	if err := a.vault.data.DomainRouting.ResetBuiltInGroup(groupID); err != nil {
		a.vault.mu.Unlock()
		return a.GetDashboardState(), err
	}
	a.vault.data.PendingApply = true
	err := a.vault.saveLocked()
	a.vault.mu.Unlock()
	a.addLog("Восстановлен встроенный пресет DPI-Direct: " + groupID)
	return a.GetDashboardState(), err
}

// SetZapretPresetEnabled toggles a built-in DPI-Direct preset (dpi-youtube or dpi-discord) ON/OFF.
func (a *NexusApp) SetZapretPresetEnabled(groupID string, enabled bool) (DashboardState, error) {
	a.vault.mu.Lock()
	if a.vault.data.DomainRouting == nil {
		a.vault.data.DomainRouting = core.DefaultDomainRouting()
	}
	a.vault.data.DomainRouting.EnsureBuiltInGroups()
	if enabled {
		_ = a.vault.data.DomainRouting.SetGroupTarget(groupID, core.TargetDPIDirect, a.validPoolIDsLocked())
	}
	if err := a.vault.data.DomainRouting.SetGroupEnabled(groupID, enabled); err != nil {
		a.vault.mu.Unlock()
		return a.GetDashboardState(), err
	}
	a.vault.data.PendingApply = true
	err := a.vault.saveLocked()
	a.vault.mu.Unlock()
	a.addLog(fmt.Sprintf("Пресет DPI-Direct %s: %v", groupID, enabled))
	return a.GetDashboardState(), err
}

// CheckZapretUpdate queries GitHub Releases for Flowseal/zapret-discord-youtube and reports
// whether a newer version is available compared to the locally installed component.
func (a *NexusApp) CheckZapretUpdate() (ZapretUpdateInfo, error) {
	meta, installed := a.readZapretMeta()
	info := ZapretUpdateInfo{
		Checked:        true,
		CheckedAt:      time.Now().Format(time.RFC3339),
		CurrentVersion: meta.Version,
	}

	ctx, cancel := context.WithTimeout(context.Background(), 14*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.zapretAPIURL(), nil)
	if err != nil {
		info.Error = err.Error()
		a.storeZapretUpdate(info)
		return info, err
	}
	req.Header.Set("User-Agent", "Z-Open/"+AppVersion)
	req.Header.Set("Accept", "application/vnd.github+json")

	client := &http.Client{Timeout: 14 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		info.Error = "не удалось проверить обновления GitHub: " + sanitizeLogMessage(err.Error(), a.sensIPs)
		a.addLog("DPI-Direct: " + info.Error)
		a.storeZapretUpdate(info)
		return info, errors.New(info.Error)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		info.Error = fmt.Sprintf("GitHub API вернул HTTP %d", resp.StatusCode)
		a.addLog("DPI-Direct: " + info.Error)
		a.storeZapretUpdate(info)
		return info, errors.New(info.Error)
	}

	var rel ghLatestRelease
	if err := json.NewDecoder(io.LimitReader(resp.Body, 2*1024*1024)).Decode(&rel); err != nil {
		info.Error = "ошибка разбора ответа GitHub Releases: " + err.Error()
		a.addLog("DPI-Direct: " + info.Error)
		a.storeZapretUpdate(info)
		return info, errors.New(info.Error)
	}

	info.LatestVersion = strings.TrimSpace(rel.TagName)
	info.ReleaseURL = strings.TrimSpace(rel.HTMLURL)
	info.PublishedAt = strings.TrimSpace(rel.PublishedAt)
	notes := strings.TrimSpace(rel.Body)
	if len(notes) > 600 {
		notes = notes[:600] + "..."
	}
	info.ReleaseNotes = notes

	// Pick the primary .zip archive asset (avoid .rar/.7z).
	for _, asset := range rel.Assets {
		if strings.HasSuffix(strings.ToLower(asset.Name), ".zip") && asset.BrowserDownloadURL != "" {
			info.DownloadURL = asset.BrowserDownloadURL
			info.AssetName = asset.Name
			info.AssetSize = asset.Size
			break
		}
	}
	if info.DownloadURL == "" && strings.TrimSpace(rel.ZipballURL) != "" {
		info.DownloadURL = strings.TrimSpace(rel.ZipballURL)
		info.AssetName = "zapret-discord-youtube-" + info.LatestVersion + ".zip"
	}

	if installed && info.LatestVersion != "" {
		info.UpdateAvailable = isNewerSemver(info.LatestVersion, meta.Version)
	}
	a.storeZapretUpdate(info)

	if info.UpdateAvailable {
		a.addLog(fmt.Sprintf("Доступно обновление Zapret (Flowseal): %s → %s", meta.Version, info.LatestVersion))
	} else if installed {
		a.addLog(fmt.Sprintf("Zapret (Flowseal) актуален (%s)", meta.Version))
	}
	return info, nil
}

func (a *NexusApp) storeZapretUpdate(info ZapretUpdateInfo) {
	a.zapretMu.Lock()
	a.zapretUpdate = info
	a.zapretMu.Unlock()
}

func (a *NexusApp) setZapretDownloadState(downloading bool, stage string) {
	a.zapretMu.Lock()
	a.zapretDownloading = downloading
	a.zapretDownloadStage = stage
	a.zapretMu.Unlock()
}

// InstallOrUpdateZapret downloads the latest official Flowseal/zapret-discord-youtube .zip release,
// verifies required files, extracts atomically into <dataDir>\zapret, and reloads winws if active.
func (a *NexusApp) InstallOrUpdateZapret() (DashboardState, error) {
	a.zapretMu.Lock()
	if a.zapretDownloading {
		a.zapretMu.Unlock()
		return a.GetDashboardState(), errors.New("загрузка Zapret уже выполняется")
	}
	a.zapretDownloading = true
	a.zapretDownloadStage = "Проверка последнего релиза Flowseal..."
	a.zapretMu.Unlock()
	defer a.setZapretDownloadState(false, "")

	upd, err := a.CheckZapretUpdate()
	if err != nil {
		a.addLog("DPI-Direct: ошибка проверки релиза: " + err.Error())
		return a.GetDashboardState(), err
	}
	if upd.DownloadURL == "" {
		msg := "в последнем релизе Flowseal не найден .zip архив"
		a.addLog("DPI-Direct: " + msg)
		return a.GetDashboardState(), errors.New(msg)
	}

	a.setZapretDownloadState(true, fmt.Sprintf("Скачивание Flowseal %s...", upd.LatestVersion))
	if err := os.MkdirAll(a.dataDir, 0755); err != nil {
		return a.GetDashboardState(), err
	}

	tmpZip := filepath.Join(a.dataDir, "zapret-download.tmp.zip")
	defer os.Remove(tmpZip)

	shaHex, err := downloadFileWithSHA256(upd.DownloadURL, tmpZip, 90*time.Second)
	if err != nil {
		msg := fmt.Sprintf("ошибка скачивания Zapret: %v", err)
		a.addLog("DPI-Direct: " + msg)
		return a.GetDashboardState(), errors.New(msg)
	}

	a.setZapretDownloadState(true, "Распаковка и проверка файлов...")
	stageDir := filepath.Join(a.dataDir, "zapret.staging")
	_ = os.RemoveAll(stageDir)
	if err := extractFlowsealZip(tmpZip, stageDir); err != nil {
		_ = os.RemoveAll(stageDir)
		msg := fmt.Sprintf("ошибка распаковки архива Flowseal: %v", err)
		a.addLog("DPI-Direct: " + msg)
		return a.GetDashboardState(), errors.New(msg)
	}

	// Verify essential binaries (zapret v2 winws2.exe + lua or zapret v1 winws.exe) and strategies exist.
	_, isV2, hasWinws := core.ResolveWinwsBinary(stageDir)
	if !hasWinws {
		_ = os.RemoveAll(stageDir)
		msg := "в архиве отсутствует обязательный файл bin\\winws2.exe или bin\\winws.exe"
		a.addLog("DPI-Direct: " + msg)
		return a.GetDashboardState(), errors.New(msg)
	}
	reqFiles := []string{
		filepath.Join("bin", "WinDivert64.sys"),
		filepath.Join("bin", "WinDivert.dll"),
		filepath.Join("bin", "cygwin1.dll"),
	}
	if isV2 {
		reqFiles = append(reqFiles,
			filepath.Join("lua", "blobs.lua"),
			filepath.Join("lua", "zapret-lib.lua"),
			filepath.Join("lua", "zapret-antidpi.lua"),
		)
	}
	for _, reqRel := range reqFiles {
		if _, err := os.Stat(filepath.Join(stageDir, reqRel)); err != nil {
			_ = os.RemoveAll(stageDir)
			msg := fmt.Sprintf("в архиве отсутствует обязательный файл %s", reqRel)
			a.addLog("DPI-Direct: " + msg)
			return a.GetDashboardState(), errors.New(msg)
		}
	}
	presets, err := core.ParseFlowsealStrategiesDir(stageDir)
	if err != nil || len(presets) == 0 {
		_ = os.RemoveAll(stageDir)
		msg := "в скачанном архиве не найдены стратегии Flowseal (*.bat)"
		a.addLog("DPI-Direct: " + msg)
		return a.GetDashboardState(), errors.New(msg)
	}

	meta := ZapretComponentMeta{
		Version:         upd.LatestVersion,
		ReleaseName:     "Flowseal/zapret-discord-youtube " + upd.LatestVersion,
		PublishedAt:     upd.PublishedAt,
		InstalledAt:     time.Now().Format(time.RFC3339),
		ArchiveSHA256:   shaHex,
		AssetName:       upd.AssetName,
		StrategiesCount: len(presets),
	}
	if mb, err := json.MarshalIndent(meta, "", "  "); err == nil {
		_ = os.WriteFile(filepath.Join(stageDir, zapretVersionFileName), mb, 0644)
	}

	// Stop active winws before replacing files on Windows (files may be locked while running).
	_, svcRun := a.queryManagedService()
	snapNow := a.vault.Snapshot()
	wasEnabled := snapNow.EnsureZapretConfig().Enabled
	if svcRun {
		f := false
		_, _ = ipc.SendControlCommand(ipc.ControlRequest{Cmd: "zapret-toggle", Enabled: &f}, 8*time.Second)
	}

	a.setZapretDownloadState(true, "Установка компонента...")
	finalDir := a.zapretDir()
	backupDir := finalDir + ".old"
	_ = os.RemoveAll(backupDir)
	if _, err := os.Stat(finalDir); err == nil {
		if err := os.Rename(finalDir, backupDir); err != nil {
			_ = os.RemoveAll(stageDir)
			return a.GetDashboardState(), fmt.Errorf("не удалось заменить каталог Zapret (файлы заняты): %w", err)
		}
	}
	if err := os.Rename(stageDir, finalDir); err != nil {
		_ = os.Rename(backupDir, finalDir)
		_ = os.RemoveAll(stageDir)
		return a.GetDashboardState(), fmt.Errorf("не удалось установить каталог Zapret: %w", err)
	}
	_ = os.RemoveAll(backupDir)
	_, _ = runHiddenTimeout(10*time.Second, "icacls.exe", finalDir, "/grant", "*S-1-5-18:(OI)(CI)F", "/grant", "*S-1-5-19:(OI)(CI)RX")

	// Set default strategy if none chosen yet.
	a.vault.mu.Lock()
	zc := a.vault.data.EnsureZapretConfig()
	zc.InstallDir = finalDir
	if strings.TrimSpace(zc.StrategyID) == "" && len(presets) > 0 {
		zc.StrategyID = presets[0].ID
	}
	_ = a.vault.saveLocked()
	a.vault.mu.Unlock()

	upd.CurrentVersion = meta.Version
	upd.UpdateAvailable = false
	a.storeZapretUpdate(upd)

	if svcRun && wasEnabled {
		t := true
		_, _ = ipc.SendControlCommand(ipc.ControlRequest{Cmd: "zapret-toggle", Enabled: &t}, 8*time.Second)
	}

	a.addLog(fmt.Sprintf("Компонент Zapret (Flowseal %s) установлен: найдено %d стратегий", meta.Version, len(presets)))
	return a.GetDashboardState(), nil
}

// RemoveZapretComponent disables DPI-Direct, stops WinDivert, and deletes <dataDir>\zapret.
func (a *NexusApp) RemoveZapretComponent() (DashboardState, error) {
	if _, svcRun := a.queryManagedService(); svcRun {
		f := false
		_, _ = ipc.SendControlCommand(ipc.ControlRequest{Cmd: "zapret-toggle", Enabled: &f}, 8*time.Second)
	}
	_ = os.RemoveAll(a.zapretDir())
	a.vault.mu.Lock()
	zc := a.vault.data.EnsureZapretConfig()
	zc.Enabled = false
	a.vault.data.PendingApply = true
	err := a.vault.saveLocked()
	a.vault.mu.Unlock()
	a.addLog("Компонент Zapret (Flowseal) удалён с диска")
	return a.GetDashboardState(), err
}

// SetZapretEnabled turns the DPI-Direct Zapret pool ON or OFF.
func (a *NexusApp) SetZapretEnabled(enabled bool) (DashboardState, error) {
	if enabled {
		if _, ok := a.readZapretMeta(); !ok {
			return a.GetDashboardState(), errors.New("сначала скачайте компонент Zapret (Flowseal)")
		}
	}
	a.vault.mu.Lock()
	zc := a.vault.data.EnsureZapretConfig()
	zc.Enabled = enabled
	zc.InstallDir = a.zapretDir()
	a.vault.data.PendingApply = true
	err := a.vault.saveLocked()
	a.vault.mu.Unlock()
	if err != nil {
		return a.GetDashboardState(), err
	}

	if _, svcRun := a.queryManagedService(); svcRun {
		en := enabled
		resp, ipcErr := ipc.SendControlCommand(ipc.ControlRequest{Cmd: "zapret-toggle", Enabled: &en}, 10*time.Second)
		if ipcErr == nil && resp != nil && !resp.OK && resp.Error != "" {
			return a.GetDashboardState(), errors.New(resp.Error)
		}
	}
	if enabled {
		a.addLog("Пул DPI-Direct (Zapret) включён")
	} else {
		a.addLog("Пул DPI-Direct (Zapret) выключен")
	}
	return a.GetDashboardState(), nil
}

// SetZapretStrategy selects a Flowseal strategy preset (or custom args) and applies it live if running.
func (a *NexusApp) SetZapretStrategy(strategyID, customArgs string) (DashboardState, error) {
	a.vault.mu.Lock()
	zc := a.vault.data.EnsureZapretConfig()
	zc.StrategyID = strings.TrimSpace(strategyID)
	zc.CustomArgs = strings.TrimSpace(customArgs)
	zc.InstallDir = a.zapretDir()
	err := a.vault.saveLocked()
	enabled := zc.Enabled
	a.vault.mu.Unlock()
	if err != nil {
		return a.GetDashboardState(), err
	}

	if _, svcRun := a.queryManagedService(); svcRun && enabled {
		resp, ipcErr := ipc.SendControlCommand(ipc.ControlRequest{
			Cmd:        "zapret-apply-strategy",
			StrategyID: strings.TrimSpace(strategyID),
			CustomArgs: strings.TrimSpace(customArgs),
		}, 10*time.Second)
		if ipcErr != nil {
			return a.GetDashboardState(), ipcErr
		}
		if resp != nil && !resp.OK {
			return a.GetDashboardState(), errors.New(resp.Error)
		}
	}
	label := strings.TrimSpace(strategyID)
	if strings.TrimSpace(customArgs) != "" {
		label = "Пользовательские флаги"
	}
	a.addLog("Выбрана стратегия DPI-Direct: " + label)
	return a.GetDashboardState(), nil
}

// SetZapretOptions saves prober preferences (16-20 KB freeze check, auto-apply, custom test URLs).
func (a *NexusApp) SetZapretOptions(checkFreeze16KB, autoApplyBest bool, probeTestURLs []string) (DashboardState, error) {
	var clean []string
	for _, raw := range probeTestURLs {
		t := strings.TrimSpace(raw)
		if t != "" {
			clean = append(clean, t)
		}
	}
	a.vault.mu.Lock()
	zc := a.vault.data.EnsureZapretConfig()
	zc.CheckFreeze16KB = checkFreeze16KB
	zc.AutoApplyBest = autoApplyBest
	zc.ProbeTestURLs = clean
	err := a.vault.saveLocked()
	a.vault.mu.Unlock()
	return a.GetDashboardState(), err
}

// StartZapretProbe launches quick, deep, or current-strategy probing inside SNCNetworkController
// strictly over the physical uplink adapter (working cleanly even while VPN pool1 is active).
func (a *NexusApp) StartZapretProbe(mode string, checkFreeze16KB, stopOnFirstPerfect bool, testURLs []string, strategyID, customArgs string) (DashboardState, error) {
	if _, ok := a.readZapretMeta(); !ok {
		return a.GetDashboardState(), errors.New("сначала скачайте компонент Zapret (Flowseal)")
	}
	_, svcRun := a.queryManagedService()
	if !svcRun {
		return a.GetDashboardState(), errors.New("для подбора стратегий сначала активируйте защиту в левом меню (работает и в режиме «Только DPI-Direct» без VPN)")
	}
	var urls []string
	for _, u := range testURLs {
		if t := strings.TrimSpace(u); t != "" {
			urls = append(urls, t)
		}
	}
	if len(urls) == 0 {
		snap := a.vault.Snapshot()
		urls = append(urls, snap.EnsureZapretConfig().ProbeTestURLs...)
	}
	resp, err := ipc.SendControlCommand(ipc.ControlRequest{
		Cmd:                "zapret-probe-start",
		ProbeMode:          mode,
		CheckFreeze16KB:    checkFreeze16KB,
		StopOnFirstPerfect: stopOnFirstPerfect,
		TestURLs:           urls,
		StrategyID:         strings.TrimSpace(strategyID),
		CustomArgs:         strings.TrimSpace(customArgs),
	}, 10*time.Second)
	if err != nil {
		return a.GetDashboardState(), err
	}
	if !resp.OK {
		return a.GetDashboardState(), errors.New(resp.Error)
	}
	a.addLog(fmt.Sprintf("Запущен подбор стратегий DPI-Direct (режим: %s, тест 16-20 КБ: %v)", mode, checkFreeze16KB))
	return a.GetDashboardState(), nil
}

// CancelZapretProbe cancels an active strategy probe run.
func (a *NexusApp) CancelZapretProbe() (DashboardState, error) {
	if _, svcRun := a.queryManagedService(); svcRun {
		_, _ = ipc.SendControlCommand(ipc.ControlRequest{Cmd: "zapret-probe-cancel"}, 5*time.Second)
	}
	a.addLog("Подбор стратегий DPI-Direct остановлен пользователем")
	return a.GetDashboardState(), nil
}

// GetZapretProbeStatus polls live progress of an active or completed strategy probe.
func (a *NexusApp) GetZapretProbeStatus() (*ipc.ZapretProbeStatus, error) {
	_, svcRun := a.queryManagedService()
	if !svcRun {
		return &ipc.ZapretProbeStatus{}, nil
	}
	resp, err := ipc.SendControlCommand(ipc.ControlRequest{Cmd: "zapret-probe-status"}, 4*time.Second)
	if err != nil {
		return nil, err
	}
	if resp.ZapretProbe == nil {
		return &ipc.ZapretProbeStatus{}, nil
	}
	return resp.ZapretProbe, nil
}

func downloadFileWithSHA256(rawURL, dstPath string, timeout time.Duration) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "Z-Open/"+AppVersion)
	client := &http.Client{Timeout: timeout}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	f, err := os.Create(dstPath)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	// Cap archive/installer download at 128 MB for safety.
	if _, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, 128*1024*1024)); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// extractFlowsealZip unpacks a Flowseal zip release, automatically stripping a single top-level wrapper folder if present.
func extractFlowsealZip(zipPath, dstDir string) error {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return err
	}
	defer zr.Close()

	// Detect common top-level directory prefix (e.g. "zapret-discord-youtube-1.10.4/").
	commonPrefix := ""
	allSharePrefix := len(zr.File) > 0
	for _, f := range zr.File {
		norm := strings.TrimPrefix(strings.ReplaceAll(f.Name, `\`, "/"), "/")
		parts := strings.SplitN(norm, "/", 2)
		if len(parts) < 2 || parts[0] == "" {
			allSharePrefix = false
			break
		}
		if commonPrefix == "" {
			commonPrefix = parts[0] + "/"
		} else if !strings.HasPrefix(norm, commonPrefix) {
			allSharePrefix = false
			break
		}
	}
	if !allSharePrefix {
		commonPrefix = ""
	}

	if err := os.MkdirAll(dstDir, 0755); err != nil {
		return err
	}
	absDst, err := filepath.Abs(dstDir)
	if err != nil {
		return err
	}

	for _, f := range zr.File {
		rel := strings.TrimPrefix(strings.ReplaceAll(f.Name, `\`, "/"), "/")
		if commonPrefix != "" {
			rel = strings.TrimPrefix(rel, commonPrefix)
		}
		rel = filepath.Clean(filepath.FromSlash(rel))
		if rel == "." || rel == "" || strings.HasPrefix(rel, "..") || filepath.IsAbs(rel) {
			continue
		}
		target := filepath.Join(absDst, rel)
		if !strings.HasPrefix(strings.ToLower(target), strings.ToLower(absDst+string(filepath.Separator))) && strings.ToLower(target) != strings.ToLower(absDst) {
			continue
		}
		if f.FileInfo().IsDir() {
			if err := os.MkdirAll(target, 0755); err != nil {
				return err
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
			return err
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
		if err != nil {
			rc.Close()
			return err
		}
		_, copyErr := io.Copy(out, io.LimitReader(rc, 32*1024*1024))
		_ = out.Close()
		_ = rc.Close()
		if copyErr != nil {
			return copyErr
		}
	}
	return nil
}

// isNewerSemver compares release tags such as "1.10.5" vs "v1.10.4" (returns true if latest > current).
func isNewerSemver(latest, current string) bool {
	l := strings.TrimSpace(strings.TrimPrefix(strings.ToLower(latest), "v"))
	c := strings.TrimSpace(strings.TrimPrefix(strings.ToLower(current), "v"))
	if l == "" || l == c {
		return false
	}
	if c == "" {
		return true
	}
	lp := strings.Split(l, ".")
	cp := strings.Split(c, ".")
	maxLen := len(lp)
	if len(cp) > maxLen {
		maxLen = len(cp)
	}
	for i := 0; i < maxLen; i++ {
		var lv, cv int
		if i < len(lp) {
			lv = parseLeadingInt(lp[i])
		}
		if i < len(cp) {
			cv = parseLeadingInt(cp[i])
		}
		if lv != cv {
			return lv > cv
		}
	}
	return l != c
}

func parseLeadingInt(s string) int {
	var digits strings.Builder
	for _, r := range s {
		if r >= '0' && r <= '9' {
			digits.WriteRune(r)
		} else {
			break
		}
	}
	n, _ := strconv.Atoi(digits.String())
	return n
}
