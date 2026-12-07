//go:build windows

package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	defaultInstallDir      = `C:\Program Files\Z Open`
	legacyInstallDir       = `C:\Program Files\SNC Nexus`
	defaultDataDir         = `C:\ProgramData\SNC-Client`
	uninstallRegSubKey     = `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\ZOpen`
	legacyUninstallRegKey  = `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\SNCNexus`
	startMenuFolderName    = `Z Open`
	clientExeName          = `SNC-Client.exe`
	serviceExeName         = `snc-service.exe`
	uninstallerExeName     = `Uninstall-Z-Open.exe`
)

type InstallOptions struct {
	InstallDir      string
	DesktopShortcut bool
	LaunchAfter     bool
}

type UninstallOptions struct {
	InstallDir     string
	RemoveUserData bool
}

func validateInstallDir(raw string) (string, error) {
	t := strings.TrimSpace(raw)
	if t == "" {
		return "", errors.New("укажите папку установки")
	}
	clean := filepath.Clean(t)
	if len(clean) < 4 || clean[1] != ':' || (clean[2] != '\\' && clean[2] != '/') {
		return "", fmt.Errorf("укажите полный путь вида C:\\Program Files\\Z Open (получено %q)", raw)
	}
	lower := strings.ToLower(clean)
	winDir := strings.ToLower(filepath.Clean(os.Getenv("WINDIR")))
	if winDir != "" && (lower == winDir || strings.HasPrefix(lower, winDir+`\`)) {
		return "", errors.New("установка внутрь системного каталога Windows запрещена")
	}
	return clean, nil
}

// extractZipPayload unpacks embedded ZIP bytes into destDir with Zip-Slip protection.
func extractZipPayload(zipBytes []byte, destDir string) (int, error) {
	if len(zipBytes) == 0 {
		return 0, errors.New("встроенный архив пуст")
	}
	r, err := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if err != nil {
		return 0, fmt.Errorf("чтение встроенного архива: %w", err)
	}
	cleanDest := filepath.Clean(destDir)
	if err := os.MkdirAll(cleanDest, 0755); err != nil {
		return 0, fmt.Errorf("создание папки установки: %w", err)
	}
	cleanupInstallerOldFiles(cleanDest)

	prefix := strings.ToLower(cleanDest) + string(os.PathSeparator)
	count := 0
	for _, f := range r.File {
		rel := filepath.Clean(strings.ReplaceAll(f.Name, "/", string(os.PathSeparator)))
		if rel == "." || rel == "" {
			continue
		}
		target := filepath.Clean(filepath.Join(cleanDest, rel))
		if !strings.HasPrefix(strings.ToLower(target), prefix) {
			return count, fmt.Errorf("небезопасный путь в архиве: %q", f.Name)
		}
		if f.FileInfo().IsDir() {
			if err := os.MkdirAll(target, 0755); err != nil {
				return count, err
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
			return count, err
		}
		rc, err := f.Open()
		if err != nil {
			return count, err
		}
		data, readErr := io.ReadAll(rc)
		_ = rc.Close()
		if readErr != nil {
			return count, readErr
		}
		if err := writeExtractedFileSafe(target, data); err != nil {
			return count, err
		}
		count++
	}
	return count, nil
}

func cleanupInstallerOldFiles(dir string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		name := ent.Name()
		if strings.Contains(name, ".old.") || strings.Contains(name, ".tmp.") {
			_ = os.Remove(filepath.Join(dir, name))
		}
	}
}

func writeExtractedFileSafe(target string, data []byte) error {
	if existing, err := os.ReadFile(target); err == nil {
		sumNew := sha256.Sum256(data)
		sumOld := sha256.Sum256(existing)
		if hex.EncodeToString(sumNew[:]) == hex.EncodeToString(sumOld[:]) {
			return nil
		}
	}
	if err := os.WriteFile(target, data, 0755); err == nil {
		return nil
	} else {
		if _, stErr := os.Stat(target); stErr != nil {
			return err
		}
		stamp := time.Now().UnixNano()
		tmpPath := fmt.Sprintf("%s.tmp.%d.%d", target, os.Getpid(), stamp)
		if wErr := os.WriteFile(tmpPath, data, 0755); wErr != nil {
			_ = os.Remove(tmpPath)
			return err
		}
		oldPath := fmt.Sprintf("%s.old.%d", target, stamp)
		if rErr := os.Rename(target, oldPath); rErr != nil {
			_ = os.Remove(tmpPath)
			return err
		}
		if rErr := os.Rename(tmpPath, target); rErr != nil {
			_ = os.Rename(oldPath, target)
			_ = os.Remove(tmpPath)
			return rErr
		}
		if p, uErr := windows.UTF16PtrFromString(oldPath); uErr == nil {
			_ = windows.MoveFileEx(p, nil, windows.MOVEFILE_DELAY_UNTIL_REBOOT)
		}
		return nil
	}
}

func Install(zipBytes []byte, opts InstallOptions, report func(step string, pct int)) error {
	if report == nil {
		report = func(string, int) {}
	}
	destDir, err := validateInstallDir(opts.InstallDir)
	if err != nil {
		return err
	}

	report("Остановка предыдущих служб и барьеров Z Open (при обновлении)...", 10)
	stopExistingServiceAndWorkers(destDir)
	cleanupLegacySNCNexus(destDir)

	report("Распаковка файлов Z Open и транспортных движков...", 35)
	if _, err := extractZipPayload(zipBytes, destDir); err != nil {
		return err
	}

	report("Регистрация деинсталлятора в системе...", 65)
	uninstallerPath := filepath.Join(destDir, uninstallerExeName)
	if selfExe, err := os.Executable(); err == nil && strings.ToLower(filepath.Clean(selfExe)) != strings.ToLower(filepath.Clean(uninstallerPath)) {
		if b, rErr := os.ReadFile(selfExe); rErr == nil {
			_ = os.WriteFile(uninstallerPath, b, 0755)
		}
	}
	if err := writeUninstallRegistry(destDir, uninstallerPath); err != nil {
		return fmt.Errorf("запись реестра удаления: %w", err)
	}

	report("Создание ярлыков в меню «Пуск» и на Рабочем столе...", 82)
	createShortcuts(destDir, uninstallerPath, opts.DesktopShortcut)

	// Гарантируем штатное деактивированное состояние после установки:
	// служба SNCNetworkController НЕ устанавливается и фильтры WFP НЕ ставятся до создания пула пользователем.
	report("Установка завершена (приложение деактивировано до создания первого пула).", 100)
	if opts.LaunchAfter {
		clientExe := filepath.Join(destDir, clientExeName)
		if _, err := os.Stat(clientExe); err == nil {
			cmd := exec.Command(clientExe)
			cmd.Dir = destDir
			_ = cmd.Start()
		}
	}
	return nil
}

func Uninstall(opts UninstallOptions, report func(step string, pct int)) error {
	if report == nil {
		report = func(string, int) {}
	}
	destDir := strings.TrimSpace(opts.InstallDir)
	if destDir == "" {
		for _, subKey := range []string{uninstallRegSubKey, legacyUninstallRegKey} {
			if k, err := registry.OpenKey(registry.LOCAL_MACHINE, subKey, registry.QUERY_VALUE|registry.WOW64_64KEY); err == nil {
				if val, _, gErr := k.GetStringValue("InstallLocation"); gErr == nil && strings.TrimSpace(val) != "" {
					destDir = val
					_ = k.Close()
					break
				}
				_ = k.Close()
			}
		}
	}
	if destDir == "" {
		if selfExe, err := os.Executable(); err == nil {
			destDir = filepath.Dir(selfExe)
		} else {
			destDir = defaultInstallDir
		}
	}
	destDir = filepath.Clean(destDir)

	report("Остановка службы SNCNetworkController и снятие WFP-фильтров...", 20)
	stopExistingServiceAndWorkers(destDir)

	report("Удаление ярлыков и записи в списке программ...", 60)
	removeShortcuts()
	_ = registry.DeleteKey(registry.LOCAL_MACHINE, uninstallRegSubKey)
	_ = registry.DeleteKey(registry.LOCAL_MACHINE, legacyUninstallRegKey)
	if !strings.EqualFold(filepath.Clean(destDir), filepath.Clean(legacyInstallDir)) {
		_ = os.RemoveAll(legacyInstallDir)
	}

	if opts.RemoveUserData {
		report("Удаление сохранённых профилей и логов C:\\ProgramData\\SNC-Client...", 80)
		_ = os.RemoveAll(defaultDataDir)
	}

	report("Планирование очистки папки установки...", 95)
	if _, err := validateInstallDir(destDir); err == nil {
		scheduleDirRemoval(destDir)
	}
	report("Z Open полностью удалён. Сетевой стек Windows в штатном режиме.", 100)
	return nil
}

func stopExistingServiceAndWorkers(installDir string) {
	candidates := []string{
		filepath.Join(installDir, serviceExeName),
		filepath.Join(legacyInstallDir, serviceExeName),
		filepath.Join(defaultDataDir, serviceExeName),
	}
	for _, svc := range candidates {
		if st, err := os.Stat(svc); err == nil && !st.IsDir() {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			cmd := exec.CommandContext(ctx, svc, "--mode=uninstall", "--remove-barrier")
			cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
			_ = cmd.Run()
			cancel()
			break
		}
	}
	terminateProcessesInDirs([]string{"snc-client.exe", "snc-service.exe", "xray.exe", "snc-singbox.exe", "winws.exe", "winws2.exe"}, installDir, legacyInstallDir, defaultDataDir)
	time.Sleep(600 * time.Millisecond)
}

// cleanupLegacySNCNexus removes leftover SNC Nexus installation directory, shortcuts, and Uninstall key
// when upgrading from older SNC Nexus builds to Z Open.
func cleanupLegacySNCNexus(destDir string) {
	_ = registry.DeleteKey(registry.LOCAL_MACHINE, legacyUninstallRegKey)
	ps := `
foreach ($scope in @('CommonPrograms', 'Programs')) {
  $p = Join-Path ([Environment]::GetFolderPath($scope)) 'SNC Nexus'
  if (Test-Path -LiteralPath $p) { Remove-Item -LiteralPath $p -Recurse -Force -ErrorAction SilentlyContinue }
}
foreach ($dtScope in @('CommonDesktopDirectory', 'Desktop')) {
  foreach ($lnk in @('SNC Nexus.lnk', 'SNC-Nexus.lnk')) {
    $d = Join-Path ([Environment]::GetFolderPath($dtScope)) $lnk
    if (Test-Path -LiteralPath $d) { Remove-Item -LiteralPath $d -Force -ErrorAction SilentlyContinue }
  }
}
`
	cmd := exec.Command("powershell.exe", "-NoProfile", "-WindowStyle", "Hidden", "-Command", ps)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	_ = cmd.Run()

	if !strings.EqualFold(filepath.Clean(destDir), filepath.Clean(legacyInstallDir)) {
		if _, err := os.Stat(legacyInstallDir); err == nil {
			_ = os.RemoveAll(legacyInstallDir)
		}
	}
}

func writeUninstallRegistry(installDir, uninstallerPath string) error {
	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, uninstallRegSubKey, registry.SET_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return err
	}
	defer k.Close()
	clientIcon := filepath.Join(installDir, clientExeName)
	_ = k.SetStringValue("DisplayName", "Z Open — Изолированный VPN и DPI-Direct")
	_ = k.SetStringValue("DisplayVersion", "1.0.1")
	_ = k.SetStringValue("Publisher", "Vivaldi")
	_ = k.SetStringValue("InstallLocation", installDir)
	_ = k.SetStringValue("DisplayIcon", clientIcon)
	_ = k.SetStringValue("UninstallString", fmt.Sprintf(`"%s" --uninstall --dir="%s"`, uninstallerPath, installDir))
	_ = k.SetStringValue("QuietUninstallString", fmt.Sprintf(`"%s" --uninstall --silent --dir="%s"`, uninstallerPath, installDir))
	_ = k.SetDWordValue("NoModify", 1)
	_ = k.SetDWordValue("NoRepair", 1)
	_ = k.SetDWordValue("EstimatedSize", 130000)
	return nil
}

func createShortcuts(installDir, uninstallerPath string, withDesktop bool) {
	targetExe := filepath.Join(installDir, clientExeName)
	ps := fmt.Sprintf(`
$ws = New-Object -ComObject WScript.Shell
$prog = Join-Path ([Environment]::GetFolderPath('CommonPrograms')) '%s'
New-Item -ItemType Directory -Force -Path $prog | Out-Null
$sc = $ws.CreateShortcut((Join-Path $prog 'Z Open.lnk'))
$sc.TargetPath = '%s'
$sc.WorkingDirectory = '%s'
$sc.IconLocation = '%s'
$sc.Save()
$un = $ws.CreateShortcut((Join-Path $prog 'Удалить Z Open.lnk'))
$un.TargetPath = '%s'
$un.Arguments = '--uninstall --dir="%s"'
$un.WorkingDirectory = '%s'
$un.IconLocation = '%s'
$un.Save()
`, startMenuFolderName, escapePS(targetExe), escapePS(installDir), escapePS(targetExe), escapePS(uninstallerPath), escapePS(installDir), escapePS(installDir), escapePS(uninstallerPath))
	if withDesktop {
		ps += fmt.Sprintf(`
$oldDt = Join-Path ([Environment]::GetFolderPath('CommonDesktopDirectory')) 'SNC Nexus.lnk'
if (Test-Path -LiteralPath $oldDt) { Remove-Item -LiteralPath $oldDt -Force -ErrorAction SilentlyContinue }
$dt = Join-Path ([Environment]::GetFolderPath('CommonDesktopDirectory')) 'Z Open.lnk'
$dsc = $ws.CreateShortcut($dt)
$dsc.TargetPath = '%s'
$dsc.WorkingDirectory = '%s'
$dsc.IconLocation = '%s'
$dsc.Save()
`, escapePS(targetExe), escapePS(installDir), escapePS(targetExe))
	}
	cmd := exec.Command("powershell.exe", "-NoProfile", "-WindowStyle", "Hidden", "-Command", ps)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	_ = cmd.Run()
}

func removeShortcuts() {
	ps := fmt.Sprintf(`
foreach ($scope in @('CommonPrograms', 'Programs')) {
  $prog = Join-Path ([Environment]::GetFolderPath($scope)) '%s'
  if (Test-Path -LiteralPath $prog) { Remove-Item -LiteralPath $prog -Recurse -Force -ErrorAction SilentlyContinue }
  $oldProg = Join-Path ([Environment]::GetFolderPath($scope)) 'SNC Nexus'
  if (Test-Path -LiteralPath $oldProg) { Remove-Item -LiteralPath $oldProg -Recurse -Force -ErrorAction SilentlyContinue }
}
foreach ($dtScope in @('CommonDesktopDirectory', 'Desktop')) {
  foreach ($lnk in @('Z Open.lnk', 'SNC Nexus.lnk', 'SNC-Nexus.lnk')) {
    $dt = Join-Path ([Environment]::GetFolderPath($dtScope)) $lnk
    if (Test-Path -LiteralPath $dt) { Remove-Item -LiteralPath $dt -Force -ErrorAction SilentlyContinue }
  }
}
`, startMenuFolderName)
	cmd := exec.Command("powershell.exe", "-NoProfile", "-WindowStyle", "Hidden", "-Command", ps)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	_ = cmd.Run()
}

func scheduleDirRemoval(destDir string) {
	cmdStr := fmt.Sprintf(`ping -n 3 127.0.0.1 >nul & rmdir /s /q "%s"`, destDir)
	cmd := exec.Command("cmd.exe", "/C", cmdStr)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	_ = cmd.Start()
}

func escapePS(s string) string {
	return strings.ReplaceAll(s, `'`, `''`)
}

func terminateProcessesInDirs(names []string, dirs ...string) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return
	}
	defer windows.CloseHandle(snap)

	var pe windows.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	if windows.Process32First(snap, &pe) != nil {
		return
	}
	selfPID := uint32(os.Getpid())
	nameSet := make(map[string]bool, len(names))
	for _, n := range names {
		nameSet[strings.ToLower(n)] = true
	}
	for {
		pid := pe.ProcessID
		if pid > 4 && pid != selfPID {
			if p, ok := queryProcImage(pid); ok {
				cleaned := filepath.Clean(p)
				base := strings.ToLower(filepath.Base(cleaned))
				dir := strings.ToLower(filepath.Dir(cleaned))
				if nameSet[base] {
					for _, d := range dirs {
						if strings.TrimSpace(d) != "" && strings.ToLower(filepath.Clean(d)) == dir {
							if h, oErr := windows.OpenProcess(windows.PROCESS_TERMINATE, false, pid); oErr == nil {
								_ = windows.TerminateProcess(h, 1)
								_ = windows.CloseHandle(h)
							}
							break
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

func queryProcImage(pid uint32) (string, bool) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "", false
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, windows.MAX_LONG_PATH)
	size := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &size); err != nil || size == 0 {
		return "", false
	}
	return windows.UTF16ToString(buf[:size]), true
}
