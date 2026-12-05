//go:build windows

package main

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// DiscoveredApp represents a selectable desktop application for pool isolation.
type DiscoveredApp struct {
	Name     string `json:"name"`
	ExePath  string `json:"exe_path"`
	Category string `json:"category"` // browser | messenger | dev | game | system | other
	Source   string `json:"source"`   // running | installed | manual
	PID      uint32 `json:"pid,omitempty"`
}

// AppDiscoveryPayload groups running and installed applications for the UI picker.
type AppDiscoveryPayload struct {
	Running   []DiscoveredApp `json:"running"`
	Installed []DiscoveredApp `json:"installed"`
}

var skipExeNames = map[string]bool{
	"svchost.exe": true, "csrss.exe": true, "wininit.exe": true, "winlogon.exe": true,
	"services.exe": true, "lsass.exe": true, "smss.exe": true, "dwm.exe": true,
	"conhost.exe": true, "dllhost.exe": true, "sihost.exe": true, "taskhostw.exe": true,
	"fontdrvhost.exe": true, "runtimebroker.exe": true, "ctfmon.exe": true,
	"searchindexer.exe": true, "searchhost.exe": true, "spoolsv.exe": true,
	"snc-service.exe": true, "snc-singbox.exe": true, "xray.exe": true, "snc-client.exe": true,
}

// ListRunningApps enumerates active non-system desktop executables via Toolhelp32 + QueryFullProcessImageName.
func ListRunningApps() []DiscoveredApp {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(snap)

	var pe windows.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	if windows.Process32First(snap, &pe) != nil {
		return nil
	}
	byPath := make(map[string]DiscoveredApp)
	for {
		pid := pe.ProcessID
		if pid > 4 {
			if p, ok := queryExePath(pid); ok {
				norm := strings.ToLower(filepath.Clean(p))
				base := strings.ToLower(filepath.Base(norm))
				if !skipExeNames[base] && !isCoreWindowsDir(norm) {
					if _, exists := byPath[norm]; !exists {
						byPath[norm] = DiscoveredApp{
							Name:     friendlyAppName(filepath.Base(p)),
							ExePath:  filepath.Clean(p),
							Category: categorizeExe(base),
							Source:   "running",
							PID:      pid,
						}
					}
				}
			}
		}
		if windows.Process32Next(snap, &pe) != nil {
			break
		}
	}
	return sortApps(byPath)
}

// ListInstalledApps discovers installed desktop applications via Start Menu shortcuts,
// Windows Uninstall registry keys, and well-known browser/messenger/tool paths.
func ListInstalledApps() []DiscoveredApp {
	byPath := make(map[string]DiscoveredApp)
	addCandidate := func(name, p string) {
		trimmed := strings.Trim(strings.TrimSpace(p), `"`)
		if idx := strings.Index(strings.ToLower(trimmed), ".exe"); idx >= 0 {
			trimmed = trimmed[:idx+4]
		}
		if trimmed == "" || !strings.EqualFold(filepath.Ext(trimmed), ".exe") {
			return
		}
		if len(trimmed) < 3 || trimmed[1] != ':' {
			return
		}
		norm := strings.ToLower(filepath.Clean(trimmed))
		base := strings.ToLower(filepath.Base(norm))
		if skipExeNames[base] || isInstallerOrUninstaller(base) || isCoreWindowsDir(norm) {
			return
		}
		st, err := os.Stat(trimmed)
		if err != nil || st.IsDir() {
			return
		}
		if _, exists := byPath[norm]; !exists {
			disp := strings.TrimSpace(name)
			if disp == "" {
				disp = friendlyAppName(filepath.Base(trimmed))
			}
			byPath[norm] = DiscoveredApp{
				Name:     disp,
				ExePath:  filepath.Clean(trimmed),
				Category: categorizeExe(base),
				Source:   "installed",
			}
		}
	}

	localAppData := os.Getenv("LOCALAPPDATA")
	appData := os.Getenv("APPDATA")
	known := []struct {
		name string
		path string
	}{
		{"Microsoft Edge", `C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`},
		{"Microsoft Edge", `C:\Program Files\Microsoft\Edge\Application\msedge.exe`},
		{"Google Chrome", `C:\Program Files\Google\Chrome\Application\chrome.exe`},
		{"Google Chrome", `C:\Program Files (x86)\Google\Chrome\Application\chrome.exe`},
		{"Google Chrome", filepath.Join(localAppData, `Google\Chrome\Application\chrome.exe`)},
		{"Mozilla Firefox", `C:\Program Files\Mozilla Firefox\firefox.exe`},
		{"Mozilla Firefox", filepath.Join(localAppData, `Mozilla Firefox\firefox.exe`)},
		{"Brave Browser", `C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe`},
		{"Brave Browser", filepath.Join(localAppData, `BraveSoftware\Brave-Browser\Application\brave.exe`)},
		{"Vivaldi", filepath.Join(localAppData, `Vivaldi\Application\vivaldi.exe`)},
		{"Vivaldi", `C:\Program Files\Vivaldi\Application\vivaldi.exe`},
		{"Yandex Browser", filepath.Join(localAppData, `Yandex\YandexBrowser\Application\browser.exe`)},
		{"Opera", filepath.Join(localAppData, `Programs\Opera\opera.exe`)},
		{"Telegram Desktop", filepath.Join(appData, `Telegram Desktop\Telegram.exe`)},
		{"Discord", filepath.Join(localAppData, `Discord\Update.exe`)},
		{"Visual Studio Code", filepath.Join(localAppData, `Programs\Microsoft VS Code\Code.exe`)},
		{"Steam", `C:\Program Files (x86)\Steam\steam.exe`},
	}
	for _, k := range known {
		addCandidate(k.name, k.path)
	}

	for _, root := range []registry.Key{registry.LOCAL_MACHINE, registry.CURRENT_USER} {
		scanAppPathsKey(root, `SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths`, addCandidate)
		for _, sub := range []string{
			`SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`,
			`SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall`,
		} {
			scanUninstallKey(root, sub, addCandidate)
		}
	}

	// Quick Start Menu & Desktop .lnk resolution (bounded 6s timeout).
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	psScript := `$sh=New-Object -ComObject WScript.Shell; @($env:ProgramData+'\Microsoft\Windows\Start Menu\Programs',$env:AppData+'\Microsoft\Windows\Start Menu\Programs',$env:USERPROFILE+'\Desktop',$env:PUBLIC+'\Desktop') | ForEach-Object { if($_ -and (Test-Path $_)){ Get-ChildItem -Path $_ -Filter *.lnk -Recurse -ErrorAction SilentlyContinue | Select-Object -First 400 } } | ForEach-Object { try { $sc=$sh.CreateShortcut($_.FullName); if($sc.TargetPath -like '*.exe'){ [pscustomobject]@{n=[IO.Path]::GetFileNameWithoutExtension($_.Name); p=$sc.TargetPath} } } catch {} } | ConvertTo-Json -Compress`
	cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-Command", psScript)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	if out, err := cmd.Output(); err == nil {
		var list []struct {
			N string `json:"n"`
			P string `json:"p"`
		}
		trimmedOut := strings.TrimSpace(string(out))
		if strings.HasPrefix(trimmedOut, "[") {
			_ = json.Unmarshal([]byte(trimmedOut), &list)
		} else if strings.HasPrefix(trimmedOut, "{") {
			var single struct {
				N string `json:"n"`
				P string `json:"p"`
			}
			if json.Unmarshal([]byte(trimmedOut), &single) == nil {
				list = append(list, single)
			}
		}
		for _, item := range list {
			addCandidate(item.N, item.P)
		}
	}

	return sortApps(byPath)
}

func scanAppPathsKey(root registry.Key, subPath string, addFn func(string, string)) {
	k, err := registry.OpenKey(root, subPath, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return
	}
	defer k.Close()
	names, err := k.ReadSubKeyNames(-1)
	if err != nil {
		return
	}
	for _, n := range names {
		sk, err := registry.OpenKey(k, n, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		exePath, _, _ := sk.GetStringValue("")
		sk.Close()
		if exePath != "" {
			addFn(friendlyAppName(n), exePath)
		}
	}
}

func scanUninstallKey(root registry.Key, subPath string, addFn func(string, string)) {
	k, err := registry.OpenKey(root, subPath, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return
	}
	defer k.Close()
	names, err := k.ReadSubKeyNames(-1)
	if err != nil {
		return
	}
	for _, n := range names {
		sk, err := registry.OpenKey(k, n, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		dispName, _, _ := sk.GetStringValue("DisplayName")
		iconPath, _, _ := sk.GetStringValue("DisplayIcon")
		sk.Close()
		if iconPath != "" {
			if idx := strings.IndexByte(iconPath, ','); idx >= 0 {
				iconPath = iconPath[:idx]
			}
			addFn(dispName, iconPath)
		}
	}
}

func queryExePath(pid uint32) (string, bool) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "", false
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, 1024)
	sz := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &sz); err != nil {
		return "", false
	}
	return windows.UTF16ToString(buf[:sz]), true
}

func isCoreWindowsDir(lowerPath string) bool {
	return strings.HasPrefix(lowerPath, `c:\windows\system32\`) ||
		strings.HasPrefix(lowerPath, `c:\windows\syswow64\`) ||
		strings.HasPrefix(lowerPath, `c:\windows\winsxs\`) ||
		strings.HasPrefix(lowerPath, `c:\windows\servicing\`)
}

func isInstallerOrUninstaller(base string) bool {
	return strings.Contains(base, "unins") || strings.Contains(base, "setup") || strings.Contains(base, "install")
}

func friendlyAppName(base string) string {
	n := strings.TrimSuffix(base, filepath.Ext(base))
	switch strings.ToLower(n) {
	case "msedge":
		return "Microsoft Edge"
	case "chrome":
		return "Google Chrome"
	case "firefox":
		return "Mozilla Firefox"
	case "vivaldi":
		return "Vivaldi"
	case "brave":
		return "Brave Browser"
	case "code":
		return "Visual Studio Code"
	default:
		return n
	}
}

func categorizeExe(lowerBase string) string {
	switch {
	case strings.Contains(lowerBase, "edge") || strings.Contains(lowerBase, "chrome") || strings.Contains(lowerBase, "firefox") || strings.Contains(lowerBase, "opera") || strings.Contains(lowerBase, "brave") || strings.Contains(lowerBase, "vivaldi") || strings.Contains(lowerBase, "browser"):
		return "browser"
	case strings.Contains(lowerBase, "telegram") || strings.Contains(lowerBase, "discord") || strings.Contains(lowerBase, "whatsapp") || strings.Contains(lowerBase, "slack") || strings.Contains(lowerBase, "zoom"):
		return "messenger"
	case strings.Contains(lowerBase, "code") || strings.Contains(lowerBase, "git") || strings.Contains(lowerBase, "terminal") || strings.Contains(lowerBase, "powershell") || strings.Contains(lowerBase, "cursor"):
		return "dev"
	case strings.Contains(lowerBase, "steam") || strings.Contains(lowerBase, "epic") || strings.Contains(lowerBase, "riot"):
		return "game"
	default:
		return "other"
	}
}

func sortApps(m map[string]DiscoveredApp) []DiscoveredApp {
	out := make([]DiscoveredApp, 0, len(m))
	for _, v := range m {
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool {
		li, lj := strings.ToLower(out[i].Name), strings.ToLower(out[j].Name)
		if li != lj {
			return li < lj
		}
		return out[i].ExePath < out[j].ExePath
	})
	return out
}
