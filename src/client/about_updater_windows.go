//go:build windows

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
	"unsafe"

	wailsrt "github.com/wailsapp/wails/v2/pkg/runtime"
	"golang.org/x/sys/windows"
)

const (
	AppName              = "Z Open"
	AppVersion           = "1.0.3"
	AppAuthor            = "Vivaldi"
	AppRepoOwner         = "neft76-design"
	AppRepoName          = "z-open"
	AppRepoURL           = "https://github.com/neft76-design/z-open"
	defaultAppReleaseAPI = "https://api.github.com/repos/neft76-design/z-open/releases/latest"
)

// ModuleInfo describes a bundled or downloadable component inside Z Open.
type ModuleInfo struct {
	Name        string `json:"name"`
	Component   string `json:"component"`
	Version     string `json:"version"`
	Author      string `json:"author"`
	License     string `json:"license"`
	Description string `json:"description"`
	Status      string `json:"status"` // bundled | installed | not_installed
	URL         string `json:"url,omitempty"`
}

// AppUpdateInfo describes the latest Z Open release check against GitHub Releases.
type AppUpdateInfo struct {
	Checked          bool   `json:"checked"`
	CheckedAt        string `json:"checked_at,omitempty"`
	CurrentVersion   string `json:"current_version"`
	LatestVersion    string `json:"latest_version,omitempty"`
	UpdateAvailable  bool   `json:"update_available"`
	ReleaseURL       string `json:"release_url,omitempty"`
	PublishedAt      string `json:"published_at,omitempty"`
	ReleaseNotes     string `json:"release_notes,omitempty"`
	DownloadURL      string `json:"download_url,omitempty"`
	AssetName        string `json:"asset_name,omitempty"`
	AssetSize        int64  `json:"asset_size,omitempty"`
	ChecksumsURL     string `json:"checksums_url,omitempty"`
	Downloading      bool   `json:"downloading"`
	DownloadStage    string `json:"download_stage,omitempty"`
	PrivateOrMissing bool   `json:"private_or_missing"`
	Error            string `json:"error,omitempty"`
}

// AboutInfo is returned to the "О программе" UI panel.
type AboutInfo struct {
	AppName  string        `json:"app_name"`
	Version  string        `json:"version"`
	Author   string        `json:"author"`
	RepoURL  string        `json:"repo_url"`
	Platform string        `json:"platform"`
	Modules  []ModuleInfo  `json:"modules"`
	Update   AppUpdateInfo `json:"update"`
}

func (a *NexusApp) appUpdaterAPIURL() string {
	if strings.TrimSpace(a.appReleaseAPI) != "" {
		return a.appReleaseAPI
	}
	return defaultAppReleaseAPI
}

func (a *NexusApp) getAppUpdateSnapshot() AppUpdateInfo {
	a.appUpdMu.Lock()
	defer a.appUpdMu.Unlock()
	cp := a.appUpdate
	if cp.CurrentVersion == "" {
		cp.CurrentVersion = AppVersion
	}
	return cp
}

func (a *NexusApp) storeAppUpdate(info AppUpdateInfo) {
	a.appUpdMu.Lock()
	a.appUpdate = info
	a.appUpdMu.Unlock()
}

// GetAboutInfo returns product metadata, author credit, all bundled modules,
// and the latest known Z Open update status.
func (a *NexusApp) GetAboutInfo() AboutInfo {
	modules := []ModuleInfo{
		{
			Name:        "Z Open Desktop UI",
			Component:   "SNC-Client.exe",
			Version:     "v" + AppVersion,
			Author:      AppAuthor,
			License:     "Proprietary / Private",
			Description: "Интерфейс управления пулами, правилами доменов, подписками, Белым списком РФ и автообновлением (Wails v2 + React 18)",
			Status:      "bundled",
			URL:         AppRepoURL,
		},
		{
			Name:        "Z Open Core Service & WFP Shield",
			Component:   "snc-service.exe, snc-env-guard*.dll",
			Version:     "v" + AppVersion,
			Author:      AppAuthor,
			License:     "Proprietary / Private",
			Description: "Служба Windows, fail-closed барьеры WFP, ETW ProcessWatcher, Split-DNS и ширма окружения",
			Status:      "bundled",
			URL:         AppRepoURL,
		},
		{
			Name:        "Xray-core",
			Component:   "xray.exe",
			Version:     "v26.11.9",
			Author:      "XTLS Project",
			License:     "MPL-2.0",
			Description: "Транспортный движок для VLESS (XHTTP/Reality/TLS), VMess, Trojan, Shadowsocks, SOCKS5 и HTTP",
			Status:      "bundled",
			URL:         "https://github.com/XTLS/Xray-core",
		},
		{
			Name:        "sing-box (extended)",
			Component:   "snc-singbox.exe",
			Version:     "v1.13.11-extended-2.0.2",
			Author:      "SagerNet / shtorm-7",
			License:     "GPL-3.0",
			Description: "Транспортный движок для Hysteria2, TUIC, WireGuard и AmneziaWG 1.0/2.0",
			Status:      "bundled",
			URL:         "https://github.com/shtorm-7/sing-box-extended",
		},
		{
			Name:        "Wintun",
			Component:   "wintun.dll",
			Version:     "v0.14.1",
			Author:      "WireGuard LLC (Jason A. Donenfeld)",
			License:     "GPL-2.0 / Prebuilt Signed Driver",
			Description: "Высокопроизводительный L3 TUN-драйвер для изолированных адаптеров SNC-Pool*-TUN",
			Status:      "bundled",
			URL:         "https://www.wintun.net/",
		},
		{
			Name:        "MinHook",
			Component:   "встроен в snc-env-guard.dll",
			Version:     "v1.3.3",
			Author:      "Tsuda Kageyu",
			License:     "BSD-2-Clause",
			Description: "Лёгкий перехват сетевых API (IP_UNICAST_IF, сокрытие TUN-адаптеров и таблиц маршрутов)",
			Status:      "bundled",
			URL:         "https://github.com/TsudaKageyu/minhook",
		},
	}

	return AboutInfo{
		AppName:  AppName,
		Version:  AppVersion,
		Author:   AppAuthor,
		RepoURL:  AppRepoURL,
		Platform: fmt.Sprintf("%s/%s", runtime.GOOS, runtime.GOARCH),
		Modules:  modules,
		Update:   a.getAppUpdateSnapshot(),
	}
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
	if _, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, 128*1024*1024)); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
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

// CheckAppUpdate checks GitHub Releases for neft76-design/z-open to detect new versions of Z Open.
func (a *NexusApp) CheckAppUpdate() (AppUpdateInfo, error) {
	info := AppUpdateInfo{
		Checked:        true,
		CheckedAt:      time.Now().Format(time.RFC3339),
		CurrentVersion: AppVersion,
	}

	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.appUpdaterAPIURL(), nil)
	if err != nil {
		info.Error = err.Error()
		a.storeAppUpdate(info)
		return info, err
	}
	req.Header.Set("User-Agent", "Z-Open/"+AppVersion)
	req.Header.Set("Accept", "application/vnd.github+json")

	resp, err := (&http.Client{Timeout: 12 * time.Second}).Do(req)
	if err != nil {
		info.Error = "не удалось проверить обновления Z Open: " + sanitizeLogMessage(err.Error(), a.sensIPs)
		a.storeAppUpdate(info)
		return info, errors.New(info.Error)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		info.PrivateOrMissing = true
		info.Error = "Репозиторий сейчас приватный или публичный релиз ещё не открыт — автопроверка заработает автоматически после открытия репозитория"
		a.storeAppUpdate(info)
		return info, nil
	}
	if resp.StatusCode != http.StatusOK {
		info.Error = fmt.Sprintf("GitHub API вернул HTTP %d", resp.StatusCode)
		a.storeAppUpdate(info)
		return info, errors.New(info.Error)
	}

	var rel ghLatestRelease
	if err := json.NewDecoder(io.LimitReader(resp.Body, 2*1024*1024)).Decode(&rel); err != nil {
		info.Error = "ошибка разбора ответа релиза GitHub: " + err.Error()
		a.storeAppUpdate(info)
		return info, errors.New(info.Error)
	}

	info.LatestVersion = strings.TrimSpace(rel.TagName)
	info.ReleaseURL = strings.TrimSpace(rel.HTMLURL)
	info.PublishedAt = strings.TrimSpace(rel.PublishedAt)
	notes := strings.TrimSpace(rel.Body)
	if len(notes) > 1200 {
		notes = notes[:1200] + "..."
	}
	info.ReleaseNotes = notes

	for _, asset := range rel.Assets {
		lower := strings.ToLower(asset.Name)
		if strings.HasSuffix(lower, ".exe") && asset.BrowserDownloadURL != "" {
			if info.DownloadURL == "" || strings.Contains(lower, "z-open-setup") {
				info.DownloadURL = asset.BrowserDownloadURL
				info.AssetName = asset.Name
				info.AssetSize = asset.Size
			}
		}
		if (lower == "sha256sums.txt" || strings.Contains(lower, "sha256")) && asset.BrowserDownloadURL != "" {
			info.ChecksumsURL = asset.BrowserDownloadURL
		}
	}

	info.UpdateAvailable = isNewerSemver(info.LatestVersion, AppVersion)
	a.storeAppUpdate(info)

	if info.UpdateAvailable {
		a.addLog(fmt.Sprintf("Доступно обновление Z Open: v%s → %s", AppVersion, info.LatestVersion))
	} else {
		a.addLog(fmt.Sprintf("Версия Z Open актуальна (v%s)", AppVersion))
	}
	return info, nil
}

// DownloadAndInstallAppUpdate downloads Z-Open-Setup.exe from the latest GitHub Release,
// verifies PE header and SHA-256 checksum (if SHA256SUMS.txt is attached), launches it elevated, and exits.
func (a *NexusApp) DownloadAndInstallAppUpdate() (AppUpdateInfo, error) {
	info, err := a.CheckAppUpdate()
	if err != nil {
		return info, err
	}
	if info.PrivateOrMissing {
		return info, errors.New(info.Error)
	}
	if info.DownloadURL == "" {
		return info, errors.New("в последнем релизе Z Open не найден установщик .exe")
	}

	setStage := func(dl bool, stage string) {
		a.appUpdMu.Lock()
		a.appUpdate.Downloading = dl
		a.appUpdate.DownloadStage = stage
		info = a.appUpdate
		a.appUpdMu.Unlock()
	}

	verTag := strings.TrimPrefix(strings.TrimSpace(info.LatestVersion), "v")
	if verTag == "" {
		verTag = "latest"
	}
	updDir := filepath.Join(os.TempDir(), "Z-Open-Update-"+verTag)
	if err := os.MkdirAll(updDir, 0755); err != nil {
		return info, err
	}
	fileName := info.AssetName
	if fileName == "" {
		fileName = "Z-Open-Setup.exe"
	}
	dstExe := filepath.Join(updDir, filepath.Base(fileName))

	setStage(true, fmt.Sprintf("Скачивание %s (%s)...", fileName, info.LatestVersion))
	defer setStage(false, "")

	gotSHA, err := downloadFileWithSHA256(info.DownloadURL, dstExe, 180*time.Second)
	if err != nil {
		return info, fmt.Errorf("ошибка скачивания обновления: %w", err)
	}

	// Verify PE MZ header.
	hdr := make([]byte, 2)
	if f, oErr := os.Open(dstExe); oErr == nil {
		_, _ = f.Read(hdr)
		_ = f.Close()
	}
	if hdr[0] != 'M' || hdr[1] != 'Z' {
		_ = os.Remove(dstExe)
		return info, errors.New("скачанный файл не является корректным исполняемым файлом Windows (MZ)")
	}

	// Verify SHA-256 against attached SHA256SUMS.txt if published with the release.
	if info.ChecksumsURL != "" {
		setStage(true, "Проверка контрольной суммы SHA-256...")
		sumsPath := filepath.Join(updDir, "SHA256SUMS.txt")
		if _, sErr := downloadFileWithSHA256(info.ChecksumsURL, sumsPath, 30*time.Second); sErr == nil {
			if rawSums, rErr := os.ReadFile(sumsPath); rErr == nil {
				if vErr := verifyReleaseChecksum(string(rawSums), fileName, gotSHA); vErr != nil {
					_ = os.Remove(dstExe)
					return info, vErr
				}
			}
		}
	}

	setStage(true, "Запуск установщика обновления...")
	verb, _ := windows.UTF16PtrFromString("runas")
	filePtr, _ := windows.UTF16PtrFromString(dstExe)
	dirPtr, _ := windows.UTF16PtrFromString(updDir)
	r1, _, callErr := procShellExecuteW.Call(0, uintptr(unsafe.Pointer(verb)), uintptr(unsafe.Pointer(filePtr)), 0, uintptr(unsafe.Pointer(dirPtr)), 1)
	if r1 <= 32 {
		return info, fmt.Errorf("не удалось запустить установщик обновления (%d: %v)", r1, callErr)
	}

	a.addLog(fmt.Sprintf("Запущен установщик обновления Z Open (%s)", info.LatestVersion))
	if a.ctx != nil {
		wailsrt.Quit(a.ctx)
	}
	return info, nil
}

// verifyReleaseChecksum checks whether SHA256SUMS.txt matches actualSHA for assetName.
func verifyReleaseChecksum(sumsText, assetName, actualSHA string) error {
	want := strings.ToLower(strings.TrimSpace(actualSHA))
	if want == "" {
		return errors.New("пустая контрольная сумма SHA-256")
	}
	baseAsset := strings.ToLower(filepath.Base(strings.TrimSpace(assetName)))
	for _, rawLine := range strings.Split(strings.ReplaceAll(sumsText, "\r\n", "\n"), "\n") {
		fields := strings.Fields(strings.TrimSpace(rawLine))
		if len(fields) < 2 {
			continue
		}
		fileToken := strings.ToLower(filepath.Base(strings.TrimPrefix(fields[1], "*")))
		if fileToken == baseAsset {
			expected := strings.ToLower(fields[0])
			if expected != want {
				return fmt.Errorf("контрольная сумма SHA-256 не совпадает для %s: ожидалось %s, получено %s", assetName, expected, want)
			}
			return nil
		}
	}
	return fmt.Errorf("файл %s не найден в SHA256SUMS.txt", assetName)
}

// OpenExternalURL safely opens an https:// repository or release URL in the default browser.
func (a *NexusApp) OpenExternalURL(rawURL string) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return errors.New("разрешены только безопасные HTTPS-ссылки")
	}
	verb, _ := windows.UTF16PtrFromString("open")
	urlPtr, _ := windows.UTF16PtrFromString(u.String())
	r1, _, callErr := procShellExecuteW.Call(0, uintptr(unsafe.Pointer(verb)), uintptr(unsafe.Pointer(urlPtr)), 0, 0, 1)
	if r1 <= 32 {
		return fmt.Errorf("не удалось открыть ссылку (%d: %v)", r1, callErr)
	}
	return nil
}
