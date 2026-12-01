//go:build windows

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/vital/snc/core"
	"github.com/vital/snc/drivers/wfp"
	"github.com/vital/snc/ipc"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const DefaultLabDir = `C:\ProgramData\SNC-Physical-Test`

var (
	user32                       = windows.NewLazySystemDLL("user32.dll")
	shell32                      = windows.NewLazySystemDLL("shell32.dll")
	kernel32                     = windows.NewLazySystemDLL("kernel32.dll")
	advapi32                     = windows.NewLazySystemDLL("advapi32.dll")
	iphlpapi                     = windows.NewLazySystemDLL("iphlpapi.dll")
	procOpenClipboard            = user32.NewProc("OpenClipboard")
	procCloseClipboard           = user32.NewProc("CloseClipboard")
	procEmptyClipboard           = user32.NewProc("EmptyClipboard")
	procGetClipboardData         = user32.NewProc("GetClipboardData")
	procGetShellWindow           = user32.NewProc("GetShellWindow")
	procGetWindowThreadProcessId = user32.NewProc("GetWindowThreadProcessId")
	procGlobalLock               = kernel32.NewProc("GlobalLock")
	procGlobalUnlock             = kernel32.NewProc("GlobalUnlock")
	procGlobalSize               = kernel32.NewProc("GlobalSize")
	procRtlMoveMemory            = kernel32.NewProc("RtlMoveMemory")
	procGetTickCount64           = kernel32.NewProc("GetTickCount64")
	procShellExecuteW            = shell32.NewProc("ShellExecuteW")
	procCreateProcessWithTokenW  = advapi32.NewProc("CreateProcessWithTokenW")
	procGetIfEntry2              = iphlpapi.NewProc("GetIfEntry2")
)

const cfUnicodeText = 13

// Prompter abstracts Win32 dialogs & live log refresh callbacks so runner logic stays testable.
type Prompter interface {
	Log(msg string)
	InfoPrompt(title, body string) bool
	YesNoPrompt(title, body string) bool
	OnStepChanged()
}

// StandRunner executes tests 0..10 against C:\ProgramData\SNC-Physical-Test and updates JournalManager.
type StandRunner struct {
	StandDir string
	BinDir   string
	LabDir   string
	Journal  *JournalManager
	UI       Prompter
}

func NewStandRunner(standDir, binDir string, jm *JournalManager, ui Prompter) *StandRunner {
	lab := DefaultLabDir
	if jm != nil && jm.State.LabDir != "" {
		lab = jm.State.LabDir
	}
	return &StandRunner{
		StandDir: standDir,
		BinDir:   binDir,
		LabDir:   lab,
		Journal:  jm,
		UI:       ui,
	}
}

func (r *StandRunner) emit(msg string) {
	r.Journal.Log(msg)
	if r.UI != nil {
		r.UI.Log(msg)
	}
}

func (r *StandRunner) mark(stepID int, status, summary string) {
	r.Journal.SetStepMeta(stepID, status, summary)
	if r.UI != nil {
		r.UI.OnStepChanged()
	}
}

// EnsureElevated re-launches the current executable with UAC ("runas") if not already elevated.
// Returns (true, nil) when a new elevated instance was spawned and the caller should exit.
func EnsureElevated() (bool, error) {
	tok := windows.GetCurrentProcessToken()
	if tok.IsElevated() {
		return false, nil
	}
	exe, err := os.Executable()
	if err != nil {
		return false, err
	}
	verb, _ := windows.UTF16PtrFromString("runas")
	filePtr, _ := windows.UTF16PtrFromString(exe)
	dirPtr, _ := windows.UTF16PtrFromString(filepath.Dir(exe))
	r1, _, callErr := procShellExecuteW.Call(0, uintptr(unsafe.Pointer(verb)), uintptr(unsafe.Pointer(filePtr)), 0, uintptr(unsafe.Pointer(dirPtr)), 1)
	if r1 <= 32 {
		return false, fmt.Errorf("UAC elevation cancelled or failed (code=%d, %v)", r1, callErr)
	}
	return true, nil
}

// ReadAndClearClipboardText reads Unicode text from Windows clipboard and immediately empties it.
func ReadAndClearClipboardText(ownerHwnd uintptr) (string, error) {
	var opened bool
	var openErr error
	for attempt := 0; attempt < 5; attempt++ {
		r1, _, err := procOpenClipboard.Call(ownerHwnd)
		if r1 != 0 {
			opened = true
			break
		}
		openErr = err
		time.Sleep(20 * time.Millisecond)
	}
	if !opened {
		return "", fmt.Errorf("не удалось открыть буфер обмена: %v", openErr)
	}
	defer procCloseClipboard.Call()

	hData, _, _ := procGetClipboardData.Call(uintptr(cfUnicodeText))
	if hData == 0 {
		return "", errors.New("буфер обмена не содержит текст (скопируйте VPN-ссылку)")
	}
	ptr, _, _ := procGlobalLock.Call(hData)
	if ptr == 0 {
		return "", errors.New("ошибка блокировки памяти буфера обмена")
	}
	sz, _, _ := procGlobalSize.Call(hData)
	if sz < 2 {
		_, _, _ = procGlobalUnlock.Call(hData)
		return "", errors.New("буфер обмена пуст")
	}
	if sz > 64*1024 {
		sz = 64 * 1024
	}
	buf := make([]uint16, sz/2)
	_, _, _ = procRtlMoveMemory.Call(uintptr(unsafe.Pointer(&buf[0])), ptr, uintptr(len(buf)*2))
	txt := windows.UTF16ToString(buf)
	_, _, _ = procGlobalUnlock.Call(hData)
	_, _, _ = procEmptyClipboard.Call()
	return strings.TrimSpace(txt), nil
}

func (r *StandRunner) svcExe() string     { return filepath.Join(r.LabDir, "snc-service.exe") }
func (r *StandRunner) uiExe() string      { return filepath.Join(r.LabDir, "snc-ui.exe") }
func (r *StandRunner) p1Probe() string    { return filepath.Join(r.LabDir, "Pool1", "p1-probe.exe") }
func (r *StandRunner) p1ProbeX86() string { return filepath.Join(r.LabDir, "Pool1", "p1-probe-x86.exe") }
func (r *StandRunner) pmProbe() string    { return filepath.Join(r.LabDir, "Pool2M", "pm-probe.exe") }
func (r *StandRunner) p2Probe() string    { return filepath.Join(r.LabDir, "Direct", "p2-probe.exe") }
func (r *StandRunner) policyPath() string { return filepath.Join(r.LabDir, "policy.json") }
func (r *StandRunner) multiPath() string  { return filepath.Join(r.LabDir, "policy-multipool.json") }
func (r *StandRunner) dpapi1Path() string { return filepath.Join(r.LabDir, "vless.dpapi") }
func (r *StandRunner) dpapi2Path() string { return filepath.Join(r.LabDir, "vless-pool2.dpapi") }

func (r *StandRunner) stageBinaries() error {
	r.emit("Копирование компонентов стенда...")
	dirs := []string{
		r.LabDir,
		filepath.Join(r.LabDir, "Pool1"),
		filepath.Join(r.LabDir, "Pool2M"),
		filepath.Join(r.LabDir, "Direct"),
	}
	for _, d := range dirs {
		if err := os.MkdirAll(d, 0755); err != nil {
			return err
		}
	}
	binFiles := []string{
		"snc-service.exe", "snc-ui.exe",
		"snc-env-guard.dll", "snc-env-guard-x64.dll", "snc-env-guard-x86.dll",
		"snc-inject-x64.exe", "snc-inject-x86.exe",
		"xray.exe", "wintun.dll",
	}
	for _, f := range binFiles {
		if err := copyFile(filepath.Join(r.BinDir, f), filepath.Join(r.LabDir, f)); err != nil {
			return err
		}
	}
	if err := copyFile(filepath.Join(r.BinDir, "snc-probe.exe"), r.p1Probe()); err != nil {
		return err
	}
	if err := copyFile(filepath.Join(r.BinDir, "snc-probe-x86.exe"), r.p1ProbeX86()); err != nil {
		return err
	}
	if err := copyFile(filepath.Join(r.BinDir, "snc-probe.exe"), r.pmProbe()); err != nil {
		return err
	}
	if err := copyFile(filepath.Join(r.BinDir, "snc-probe.exe"), r.p2Probe()); err != nil {
		return err
	}

	r.emit("Настройка прав доступа каталога...")
	_, _ = runHiddenCmdTimeout(20*time.Second, "icacls.exe", r.LabDir, "/grant", "*S-1-5-19:(OI)(CI)RX", "/grant", "*S-1-15-2-1:(OI)(CI)RX", "/grant", "*S-1-15-2-2:(OI)(CI)RX")
	return nil
}

// IntakeKeyFromClipboard reads a VPN URI from clipboard, seals it into LocalMachine DPAPI, and clears clipboard.
func (r *StandRunner) IntakeKeyFromClipboard(slot int) (string, error) {
	rawURI, err := ReadAndClearClipboardText(0)
	if err != nil {
		return "", err
	}
	return r.ProcessAndSealKey(slot, rawURI)
}

// ProcessAndSealKey validates rawURI, resolves its server IPv4 with a bounded timeout,
// and seals it in-process using LocalMachine DPAPI without staging heavy binaries.
func (r *StandRunner) ProcessAndSealKey(slot int, rawURI string) (string, error) {
	rawBytes := []byte(strings.TrimSpace(rawURI))
	defer clear(rawBytes)

	parsed, err := core.ParseVPNURI(string(rawBytes))
	if err != nil {
		return "", fmt.Errorf("некорректная ссылка VPN: %w", err)
	}
	ips, err := resolveHostIPv4Timeout(parsed.Address, 8*time.Second)
	if err != nil {
		return "", err
	}
	for _, ip := range ips {
		r.Journal.AddSensitiveIP(ip)
	}
	if err := os.MkdirAll(r.LabDir, 0755); err != nil {
		return "", err
	}

	outBlob := r.dpapi1Path()
	if slot == 2 {
		outBlob = r.dpapi2Path()
	}
	blob, err := core.ProtectLocalMachine(rawBytes)
	if err != nil {
		return "", fmt.Errorf("ошибка DPAPI запечатывания: %w", err)
	}
	if err := core.WriteSystemAdminFile(outBlob, blob); err != nil {
		return "", fmt.Errorf("ошибка сохранения DPAPI файла: %w", err)
	}

	r.Journal.mu.Lock()
	if slot == 1 {
		r.Journal.State.Vpn1ServerIPs = ips
		r.Journal.State.Vpn1Port = parsed.Port
		r.Journal.State.Key1Redacted = parsed.RedactedString()
	} else {
		r.Journal.State.Vpn2ServerIPs = ips
		r.Journal.State.Vpn2Port = parsed.Port
		r.Journal.State.Key2Redacted = parsed.RedactedString()
		r.Journal.State.Pool2Configured = true
	}
	_ = r.Journal.SaveLocked()
	r.Journal.mu.Unlock()

	r.emit(fmt.Sprintf("Ключ %d запечатан в DPAPI: %s", slot, parsed.RedactedString()))
	return parsed.RedactedString(), nil
}

// RunStep executes one numbered test 0..10 and persists results cleanly.
func (r *StandRunner) RunStep(stepID int) {
	r.mark(stepID, "running", "Выполняется...")
	var err error
	var summary string

	switch stepID {
	case 0:
		summary, err = r.runStep0Preflight()
	case 1:
		summary, err = r.runStep1Barrier()
	case 2:
		summary, err = r.runStep2ServiceAndPools()
	case 3:
		summary, err = r.runStep3Edge()
	case 4:
		summary, err = r.runStep4MultiPool()
	case 5:
		summary, err = r.runStep5XrayCrash()
	case 6:
		summary, err = r.runStep6WifiSwitch()
	case 7:
		summary, err = r.runStep7SleepWake()
	case 8:
		summary, err = r.runStep8UiChecklist()
	case 9:
		summary, err = r.runStep9RebootT10()
	case 10:
		summary, err = r.runStep10Uninstall()
	default:
		err = fmt.Errorf("неизвестный шаг %d", stepID)
	}

	if err != nil {
		msg := SanitizeText(err.Error(), r.Journal.State.SensitiveIPs)
		r.emit(fmt.Sprintf("Шаг %d завершился ошибкой: %s", stepID, msg))
		r.mark(stepID, "fail", msg)
		return
	}
	r.emit(fmt.Sprintf("Шаг %d выполнен: %s", stepID, summary))
	r.mark(stepID, "pass", summary)
}

// RunEmergencyCleanup removes SNCNetworkController and clears all SNC WFP barriers.
func (r *StandRunner) RunEmergencyCleanup() error {
	r.emit("Аварийная очистка: удаление службы и снятие всех SNC WFP-барьеров...")
	exe := r.svcExe()
	if _, err := os.Stat(exe); err != nil {
		exe = filepath.Join(r.BinDir, "snc-service.exe")
	}
	out, err := runHiddenCmd(exe, "--mode=uninstall", "--remove-barrier")
	clean := SanitizeText(strings.TrimSpace(out), r.Journal.State.SensitiveIPs)
	r.emit("Результат очистки: " + clean)
	return err
}

func (r *StandRunner) runStep0Preflight() (string, error) {
	r.emit("=== [0] Preflight, проверка SHA-256 и подготовка политик ===")
	manifestPath := filepath.Join(r.StandDir, "MANIFEST_SHA256.txt")
	entries, err := VerifyManifest(manifestPath, r.BinDir)
	if err != nil {
		return "", err
	}
	if err := r.stageBinaries(); err != nil {
		return "", err
	}

	if len(r.Journal.State.Vpn1ServerIPs) == 0 || fileMissing(r.dpapi1Path()) {
		return "", errors.New("сначала вставьте основной VPN-ключ из буфера (кнопка «1. Вставить VPN-ключ из буфера»)")
	}

	edgePath := detectEdgePath()
	r.Journal.mu.Lock()
	r.Journal.State.HasEdge = edgePath != ""
	r.Journal.State.EdgePath = edgePath
	_ = r.Journal.SaveLocked()
	r.Journal.mu.Unlock()

	baseProbe := invokeProbe(r.p2Probe(), "--host", "api.ipify.org", "--port", "80", "--retry-seconds=0")

	p1Apps := []string{r.p1Probe(), r.p1ProbeX86()}
	if edgePath != "" {
		p1Apps = append(p1Apps, edgePath)
	}
	pol := &core.PoolPolicy{
		Tun: core.TunConfig{
			Name:        "SNC-Pool1-TUN",
			AddressCIDR: "10.240.0.2/24",
			GatewayIP:   "10.240.0.1",
			DNSServers:  []string{"1.1.1.1", "8.8.8.8"},
			MTU:         1500,
			Metric:      500,
		},
		Pool1Apps:        p1Apps,
		Pool2Apps:        []string{r.p2Probe()},
		XrayExePath:      filepath.Join(r.LabDir, "xray.exe"),
		VpnServerIPs:     r.Journal.State.Vpn1ServerIPs,
		VpnServerPort:    r.Journal.State.Vpn1Port,
		BlockIPv6ForPool: true,
	}
	if err := writeJSONFile(r.policyPath(), pol); err != nil {
		return "", err
	}

	p2IPs := r.Journal.State.Vpn1ServerIPs
	p2Port := r.Journal.State.Vpn1Port
	p2Dpapi := ""
	if r.Journal.State.Pool2Configured && len(r.Journal.State.Vpn2ServerIPs) > 0 && !fileMissing(r.dpapi2Path()) {
		p2IPs = r.Journal.State.Vpn2ServerIPs
		p2Port = r.Journal.State.Vpn2Port
		p2Dpapi = r.dpapi2Path()
	}
	multiPol := &core.PoolPolicy{
		Tun:         pol.Tun,
		Pool1Apps:   []string{r.p1Probe()},
		Pool2Apps:   []string{r.p2Probe()},
		XrayExePath: pol.XrayExePath,
		ExtraPools: []core.VpnPoolSpec{
			{
				ID: "pool2",
				Tun: core.TunConfig{
					Name:        "SNC-Pool2-TUN",
					AddressCIDR: "10.240.1.2/24",
					GatewayIP:   "10.240.1.1",
					DNSServers:  []string{"1.1.1.1", "8.8.8.8"},
					MTU:         1500,
					Metric:      510,
				},
				Apps:           []string{r.pmProbe()},
				VlessDpapiFile: p2Dpapi,
				VpnServerIPs:   p2IPs,
				VpnServerPort:  p2Port,
			},
		},
		VpnServerIPs:     pol.VpnServerIPs,
		VpnServerPort:    pol.VpnServerPort,
		BlockIPv6ForPool: true,
	}
	if err := writeJSONFile(r.multiPath(), multiPol); err != nil {
		return "", err
	}

	v1, err := runHiddenCmd(r.svcExe(), "--mode=validate-config", "--policy="+r.policyPath(), "--vless-dpapi-file="+r.dpapi1Path())
	if err != nil {
		return "", fmt.Errorf("validate-config (single) ошибка: %v (%s)", err, v1)
	}
	v2, err := runHiddenCmd(r.svcExe(), "--mode=validate-config", "--policy="+r.multiPath(), "--vless-dpapi-file="+r.dpapi1Path())
	if err != nil {
		return "", fmt.Errorf("validate-config (multi) ошибка: %v (%s)", err, v2)
	}

	sysInfo := collectHostEnvSnapshot()
	r.Journal.mu.Lock()
	r.Journal.Report.Preflight = map[string]any{
		"timestamp":               time.Now().Format(time.RFC3339),
		"manifest_count":          len(entries),
		"manifest_all_match":      true,
		"system_env":              sysInfo,
		"edge_found":              edgePath != "",
		"direct_baseline":         baseProbe,
		"dual_key_configured":     r.Journal.State.Pool2Configured,
		"validate_single_redacted": SanitizeText(strings.TrimSpace(v1), r.Journal.State.SensitiveIPs),
		"validate_multi_redacted":  SanitizeText(strings.TrimSpace(v2), r.Journal.State.SensitiveIPs),
	}
	_ = r.Journal.SaveLocked()
	r.Journal.mu.Unlock()
	return fmt.Sprintf("OK (бинарников=%d, Edge=%v)", len(entries), edgePath != ""), nil
}

func (r *StandRunner) runStep1Barrier() (string, error) {
	if err := r.requireStaged(); err != nil {
		return "", err
	}
	r.emit("=== [1] Статический WFP-барьер до туннеля (Fail-Closed) ===")
	_ = stopServiceIfRunning("SNCNetworkController")
	out, err := runHiddenCmd(r.svcExe(), "--mode=apply-barrier", "--policy="+r.policyPath())
	if err != nil {
		return "", fmt.Errorf("apply-barrier ошибка: %v (%s)", err, out)
	}
	var st wfp.BarrierStatus
	if jErr := json.Unmarshal([]byte(out), &st); jErr != nil {
		return "", jErr
	}
	p1 := invokeProbe(r.p1Probe(), "--host", "api.ipify.org", "--port", "80", "--retry-seconds=0")
	p1x86 := invokeProbe(r.p1ProbeX86(), "--host", "api.ipify.org", "--port", "80", "--retry-seconds=0")
	p2 := invokeProbe(r.p2Probe(), "--host", "api.ipify.org", "--port", "80", "--retry-seconds=0")

	passed := st.ProviderPresent && st.BootTimeFilters > 0 && st.PersistentFilters > 0 && !probeBool(p1, "http_ok") && !probeBool(p1x86, "http_ok") && probeBool(p2, "http_ok")
	r.Journal.mu.Lock()
	r.Journal.Report.Test01Barrier = map[string]any{
		"passed":           passed,
		"static_barrier":   st,
		"pool1_x64_pre":    p1,
		"pool1_x86_pre":    p1x86,
		"pool2_direct_pre": p2,
	}
	_ = r.Journal.SaveLocked()
	r.Journal.mu.Unlock()
	if !passed {
		return "", fmt.Errorf("ожидалась блокировка Пула 1 и работа Пула 2 (boot=%d, pers=%d)", st.BootTimeFilters, st.PersistentFilters)
	}
	return fmt.Sprintf("OK (BOOTTIME=%d, PERSISTENT=%d)", st.BootTimeFilters, st.PersistentFilters), nil
}

func (r *StandRunner) runStep2ServiceAndPools() (string, error) {
	if err := r.requireStaged(); err != nil {
		return "", err
	}
	r.emit("=== [2] Служба SNCNetworkController, Пул 1 (x64/x86/child/WSASendMsg) и Пул 2 ===")
	ctl, err := r.ensureServiceRunning()
	if err != nil {
		return "", err
	}
	xPid := int(ctl.Pools[0].XrayPID)
	txB, rxB := getTunOctets("SNC-Pool1-TUN")

	p1X64 := runAutoProbe(r.p1Probe(), []string{"--host", "api.ipify.org", "--port", "80", "--retry-seconds=15", "--expect-pool=pool1", fmt.Sprintf("--forbidden-pid=%d", xPid)}, filepath.Join(r.LabDir, "t2-p1-64.json"), 35*time.Second)
	p1X86 := runAutoProbe(r.p1ProbeX86(), []string{"--host", "api.ipify.org", "--port", "80", "--retry-seconds=15", "--expect-pool=pool1", fmt.Sprintf("--forbidden-pid=%d", xPid)}, filepath.Join(r.LabDir, "t2-p1-86.json"), 35*time.Second)
	cross := runAutoProbe(r.p1Probe(), []string{"--host", "api.ipify.org", "--port", "80", "--retry-seconds=15", "--expect-pool=pool1", "--spawn-child", "--spawn-child-exe=" + r.p1ProbeX86(), fmt.Sprintf("--forbidden-pid=%d", xPid)}, filepath.Join(r.LabDir, "t2-cross.json"), 40*time.Second)
	heavy := runAutoProbe(r.p1Probe(), []string{"--host", "api.ipify.org", "--port", "80", "--retry-seconds=15", "--expect-pool=pool1", "--test-getaddrinfoex", "--test-wsasendmsg", fmt.Sprintf("--forbidden-pid=%d", xPid)}, filepath.Join(r.LabDir, "t2-heavy.json"), 40*time.Second)
	txA, rxA := getTunOctets("SNC-Pool1-TUN")
	p2 := runAutoProbe(r.p2Probe(), []string{"--host", "api.ipify.org", "--port", "80", "--retry-seconds=15", "--expect-pool=pool2", "--test-tun-bind", fmt.Sprintf("--forbidden-pid=%d", xPid)}, filepath.Join(r.LabDir, "t2-p2.json"), 45*time.Second)

	h1 := probeString(p1X64, "external_ip_hash")
	h2 := probeString(p2, "external_ip_hash")
	differs := h1 != "" && h2 != "" && h1 != h2
	childOk := false
	if ch, ok := cross["child_report"].(map[string]any); ok {
		childOk = probeBool(ch, "http_ok") && probeString(ch, "local_ip") == "10.240.0.2"
	}

	passed := probeBool(p1X64, "http_ok") && probeString(p1X64, "local_ip") == "10.240.0.2" && !probeBool(p1X64, "saw_ethernet") &&
		probeBool(p1X86, "http_ok") && probeString(p1X86, "local_ip") == "10.240.0.2" &&
		childOk &&
		probeBool(heavy, "getaddrinfoex_ok") && probeBool(heavy, "wsasendmsg_ok") && probeString(heavy, "wsasendmsg_local_ip") == "10.240.0.2" &&
		probeBool(p2, "http_ok") && !probeBool(p2, "bind_tun_attempt_ok") && !probeBool(p2, "saw_tun_adapter") && !probeBool(p2, "saw_forbidden_pid")

	r.Journal.mu.Lock()
	r.Journal.Report.Test02Service = map[string]any{
		"passed":                     passed,
		"exit_ip_differs_from_direct": differs,
		"controller_status":          ctl,
		"pool1_x64":                  p1X64,
		"pool1_x86":                  p1X86,
		"cross_arch_x64_to_x86":      cross,
		"heavy_winsock":              heavy,
		"pool2_direct":               p2,
		"tun_tx_delta_bytes":         int64(txA - txB),
		"tun_rx_delta_bytes":         int64(rxA - rxB),
	}
	_ = r.Journal.SaveLocked()
	r.Journal.mu.Unlock()
	if !passed {
		return "", errors.New("не все проверки изоляции Пул 1 / Пул 2 завершились успешно")
	}
	return fmt.Sprintf("OK (ExitIPDiffers=%v, TX+=%d, RX+=%d)", differs, txA-txB, rxA-rxB), nil
}

func (r *StandRunner) runStep3Edge() (string, error) {
	if err := r.requireStaged(); err != nil {
		return "", err
	}
	r.emit("=== [3] Microsoft Edge (штатная песочница HTTP + HTTPS + автоподхват) ===")
	edge := r.Journal.State.EdgePath
	if edge == "" {
		edge = detectEdgePath()
	}
	if edge == "" {
		r.Journal.mu.Lock()
		r.Journal.Report.Test03Edge = map[string]any{"edge_found": false, "passed": false}
		_ = r.Journal.SaveLocked()
		r.Journal.mu.Unlock()
		return "", errors.New("msedge.exe не найден на этом ПК")
	}
	if _, err := r.ensureServiceRunning(); err != nil {
		return "", err
	}
	eHTTP := r.runEdgeDump(edge, "http://api.ipify.org/", "http")
	eHTTPS := r.runEdgeDump(edge, "https://api.ipify.org/", "https")
	passed := probeInt(eHTTP, "exit_code") == 0 && probeBool(eHTTP, "saw_external_ipv4") &&
		probeInt(eHTTPS, "exit_code") == 0 && probeBool(eHTTPS, "saw_external_ipv4")

	svcLogTail := ""
	if b, err := os.ReadFile(filepath.Join(r.LabDir, "snc-service.log")); err == nil {
		s := SanitizeText(string(b), r.Journal.State.SensitiveIPs)
		if len(s) > 4000 {
			s = s[len(s)-4000:]
		}
		svcLogTail = s
	}

	r.emit(fmt.Sprintf(
		"Edge диагностика: HTTP(exit=%v, inTime=%v, deElev=%v, len=%v, ip=%v, tx+=%v, err=%q) | HTTPS(exit=%v, inTime=%v, deElev=%v, len=%v, ip=%v, tx+=%v, err=%q)",
		eHTTP["exit_code"], eHTTP["completed_in_time"], eHTTP["launched_deelevated"], eHTTP["stdout_len"], eHTTP["saw_external_ipv4"], eHTTP["tun_tx_delta_bytes"], eHTTP["err_tail"],
		eHTTPS["exit_code"], eHTTPS["completed_in_time"], eHTTPS["launched_deelevated"], eHTTPS["stdout_len"], eHTTPS["saw_external_ipv4"], eHTTPS["tun_tx_delta_bytes"], eHTTPS["err_tail"],
	))

	r.Journal.mu.Lock()
	r.Journal.Report.Test03Edge = map[string]any{
		"passed":           passed,
		"edge_found":       true,
		"edge_http":        eHTTP,
		"edge_https":       eHTTPS,
		"service_log_tail": svcLogTail,
	}
	_ = r.Journal.SaveLocked()
	r.Journal.mu.Unlock()
	if !passed {
		return "", fmt.Errorf("Edge HTTP/HTTPS не вернул IP через туннель (HTTP=%v, HTTPS=%v)", eHTTP["exit_code"], eHTTPS["exit_code"])
	}
	return "OK (HTTP и HTTPS через SNC-Pool1-TUN)", nil
}

func (r *StandRunner) runStep4MultiPool() (string, error) {
	if err := r.requireStaged(); err != nil {
		return "", err
	}
	r.emit("=== [4] Многопуловость D28 (2 одновременных TUN + Direct + Named Pipe) ===")
	wasRunning := isServiceRunning("SNCNetworkController")
	if wasRunning {
		_ = stopServiceIfRunning("SNCNetworkController")
		time.Sleep(1 * time.Second)
	}
	killProcessesByName("xray.exe")

	cmd := exec.Command(r.svcExe(), "--mode=run-foreground", "--policy="+r.multiPath(), "--vless-dpapi-file="+r.dpapi1Path())
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	var errBuf bytes.Buffer
	cmd.Stderr = &errBuf
	if err := cmd.Start(); err != nil {
		return "", fmt.Errorf("запуск многопулового контроллера: %w", err)
	}
	defer func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
			_, _ = cmd.Process.Wait()
		}
		killProcessesByName("xray.exe")
		if wasRunning {
			_, _ = runHiddenCmd(r.svcExe(), "--mode=apply-barrier", "--policy="+r.policyPath())
			_ = startServiceWait("SNCNetworkController", 10*time.Second)
			_, _ = waitPoolUp("pool1", 20*time.Second)
		}
	}()

	var m1 *ipc.ControlResponse
	dl := time.Now().Add(35 * time.Second)
	for time.Now().Before(dl) {
		st, cErr := ipc.SendControlCommand(ipc.ControlRequest{Cmd: "status"}, 2*time.Second)
		if cErr == nil && st.OK && len(st.Pools) >= 2 && st.Pools[0].Up && st.Pools[1].Up && st.Pools[0].XrayPID > 0 && st.Pools[1].XrayPID > 0 && st.Pools[0].XrayPID != st.Pools[1].XrayPID {
			m1 = st
			break
		}
		time.Sleep(350 * time.Millisecond)
	}
	if m1 == nil {
		return "", fmt.Errorf("таймаут поднятия 2 одновременных TUN: %s", SanitizeText(errBuf.String(), r.Journal.State.SensitiveIPs))
	}

	xp1 := m1.Pools[0].XrayPID
	xp2 := m1.Pools[1].XrayPID
	m2A := runAutoProbe(r.p1Probe(), []string{"--host", "api.ipify.org", "--port", "80", "--retry-seconds=12", "--expect-pool=pool1", "--test-tun-bind", "--tun-ip=10.240.1.2", fmt.Sprintf("--forbidden-pid=%d", xp1)}, filepath.Join(r.LabDir, "m2a.json"), 40*time.Second)
	m2B := runAutoProbe(r.pmProbe(), []string{"--host", "api.ipify.org", "--port", "80", "--retry-seconds=12", "--expect-pool=pool1", "--test-tun-bind", "--tun-ip=10.240.0.2", fmt.Sprintf("--forbidden-pid=%d", xp2)}, filepath.Join(r.LabDir, "m2b.json"), 40*time.Second)
	m2D := runAutoProbe(r.p2Probe(), []string{"--host", "api.ipify.org", "--port", "80", "--retry-seconds=12", "--expect-pool=pool2", "--test-tun-bind", "--tun-ip=10.240.0.2", fmt.Sprintf("--forbidden-pid=%d", xp1)}, filepath.Join(r.LabDir, "m2d.json"), 45*time.Second)

	stopResp, _ := ipc.SendControlCommand(ipc.ControlRequest{Cmd: "stop-pool", PoolID: "pool2"}, 10*time.Second)
	bStopped := invokeProbe(r.pmProbe(), "--host", "api.ipify.org", "--port", "80", "--retry-seconds=0")
	aStopped := runAutoProbe(r.p1Probe(), []string{"--host", "api.ipify.org", "--port", "80", "--retry-seconds=10", "--expect-pool=pool1"}, filepath.Join(r.LabDir, "m4a.json"), 35*time.Second)
	startResp, _ := ipc.SendControlCommand(ipc.ControlRequest{Cmd: "start-pool", PoolID: "pool2"}, 20*time.Second)
	bResumed := runAutoProbe(r.pmProbe(), []string{"--host", "api.ipify.org", "--port", "80", "--retry-seconds=12", "--expect-pool=pool1"}, filepath.Join(r.LabDir, "m4b.json"), 40*time.Second)

	passed := probeBool(m2A, "http_ok") && probeString(m2A, "local_ip") == "10.240.0.2" && !probeBool(m2A, "bind_tun_attempt_ok") &&
		probeBool(m2B, "http_ok") && probeString(m2B, "local_ip") == "10.240.1.2" && !probeBool(m2B, "bind_tun_attempt_ok") &&
		probeBool(m2D, "http_ok") && !probeBool(m2D, "saw_tun_adapter") && !probeBool(m2D, "bind_tun_attempt_ok") &&
		!probeBool(bStopped, "http_ok") && probeBool(aStopped, "http_ok") && probeBool(bResumed, "http_ok") && probeString(bResumed, "local_ip") == "10.240.1.2"

	r.Journal.mu.Lock()
	r.Journal.Report.Test04MultiPool = map[string]any{
		"passed":          passed,
		"m1_dual_status":  m1,
		"m2_pool1":        m2A,
		"m2_pool2":        m2B,
		"m2_direct":       m2D,
		"m4_after_stop":   stopResp,
		"m4_pool2_blocked": bStopped,
		"m4_pool1_ok":     aStopped,
		"m4_after_start":  startResp,
		"m4_pool2_resumed": bResumed,
	}
	_ = r.Journal.SaveLocked()
	r.Journal.mu.Unlock()
	if !passed {
		return "", errors.New("одна из проверок многопуловости M1-M4 не прошла")
	}
	return "OK (2 одновременных TUN + Direct + stop/start pool2)", nil
}

func (r *StandRunner) runStep5XrayCrash() (string, error) {
	if err := r.requireStaged(); err != nil {
		return "", err
	}
	r.emit("=== [5] Аварийное падение xray.exe и авто-перезапуск ===")
	ctl, err := r.ensureServiceRunning()
	if err != nil {
		return "", err
	}
	pidBefore := ctl.Pools[0].XrayPID
	if err := killProcessByPID(pidBefore); err != nil {
		return "", fmt.Errorf("не удалось завершить xray.exe (PID %d): %w", pidBefore, err)
	}
	r.emit(fmt.Sprintf("Завершён xray.exe (PID %d), ожидание отзыва TUN и авто-перезапуска...", pidBefore))
	sawRevoke := false
	var pidAfter uint32
	dl := time.Now().Add(25 * time.Second)
	for time.Now().Before(dl) {
		if vb, vErr := wfp.NewManager().VerifyBarriers(); vErr == nil && vb.TunnelFilters == 0 {
			sawRevoke = true
		}
		if st, sErr := ipc.SendControlCommand(ipc.ControlRequest{Cmd: "status"}, 1500*time.Millisecond); sErr == nil && st.OK && len(st.Pools) > 0 && st.Pools[0].Up && st.Pools[0].XrayPID > 0 && st.Pools[0].XrayPID != pidBefore {
			pidAfter = st.Pools[0].XrayPID
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	p1 := runAutoProbe(r.p1Probe(), []string{"--host", "api.ipify.org", "--port", "80", "--retry-seconds=12", "--expect-pool=pool1", fmt.Sprintf("--forbidden-pid=%d", pidAfter)}, filepath.Join(r.LabDir, "t5-p1.json"), 35*time.Second)
	p2 := runAutoProbe(r.p2Probe(), []string{"--host", "api.ipify.org", "--port", "80", "--retry-seconds=12", "--expect-pool=pool2", "--test-tun-bind", fmt.Sprintf("--forbidden-pid=%d", pidAfter)}, filepath.Join(r.LabDir, "t5-p2.json"), 40*time.Second)
	passed := pidAfter > 0 && pidAfter != pidBefore && probeBool(p1, "http_ok") && probeString(p1, "local_ip") == "10.240.0.2" && probeBool(p2, "http_ok") && !probeBool(p2, "bind_tun_attempt_ok")

	r.Journal.mu.Lock()
	r.Journal.Report.Test05XrayCrash = map[string]any{
		"passed":               passed,
		"xray_pid_before":      pidBefore,
		"xray_pid_after":       pidAfter,
		"saw_transient_revoke": sawRevoke,
		"pool1_after":          p1,
		"pool2_after":          p2,
	}
	_ = r.Journal.SaveLocked()
	r.Journal.mu.Unlock()
	if !passed {
		return "", errors.New("xray.exe не перезапустился или пулы не восстановились")
	}
	return fmt.Sprintf("OK (PID %d -> %d)", pidBefore, pidAfter), nil
}

func (r *StandRunner) runStep6WifiSwitch() (string, error) {
	if err := r.requireStaged(); err != nil {
		return "", err
	}
	if _, err := r.ensureServiceRunning(); err != nil {
		return "", err
	}
	nicBefore := collectPhysicalNics()

	if !r.UI.InfoPrompt("Шаг 6.1 — Отключение сети", "Отключите Wi-Fi или выньте сетевой кабель на этом тестовом ПК, затем нажмите OK.") {
		return "", errors.New("отменено пользователем")
	}
	outage := invokeProbe(r.p1Probe(), "--host", "api.ipify.org", "--port", "80", "--retry-seconds=0")

	if !r.UI.InfoPrompt("Шаг 6.2 — Смена / включение сети", "Подключитесь к ДРУГОЙ сети Wi-Fi (или восстановите кабель/Wi-Fi). Когда появится доступ в сеть, нажмите OK.") {
		return "", errors.New("отменено пользователем")
	}
	_, _ = waitPoolUp("pool1", 25*time.Second)
	nicAfter := collectPhysicalNics()
	txB, rxB := getTunOctets("SNC-Pool1-TUN")
	p1 := runAutoProbe(r.p1Probe(), []string{"--host", "api.ipify.org", "--port", "80", "--retry-seconds=15", "--expect-pool=pool1"}, filepath.Join(r.LabDir, "t6-p1.json"), 40*time.Second)
	txA, rxA := getTunOctets("SNC-Pool1-TUN")
	p2 := runAutoProbe(r.p2Probe(), []string{"--host", "api.ipify.org", "--port", "80", "--retry-seconds=15", "--expect-pool=pool2", "--test-tun-bind"}, filepath.Join(r.LabDir, "t6-p2.json"), 40*time.Second)

	passed := !probeBool(outage, "http_ok") && probeBool(p1, "http_ok") && probeString(p1, "local_ip") == "10.240.0.2" && probeBool(p2, "http_ok") && !probeBool(p2, "bind_tun_attempt_ok")
	r.Journal.mu.Lock()
	r.Journal.Report.Test06WifiSwitch = map[string]any{
		"passed":             passed,
		"nic_before":         nicBefore,
		"during_outage":      outage,
		"nic_after":          nicAfter,
		"recovered_pool1":    p1,
		"recovered_pool2":    p2,
		"tun_tx_delta_bytes": int64(txA - txB),
		"tun_rx_delta_bytes": int64(rxA - rxB),
	}
	_ = r.Journal.SaveLocked()
	r.Journal.mu.Unlock()
	if !passed {
		return "", errors.New("восстановление после смены Wi-Fi не подтверждено")
	}
	return "OK (обрыв блокирован, восстановление после смены сети)", nil
}

func (r *StandRunner) runStep7SleepWake() (string, error) {
	if err := r.requireStaged(); err != nil {
		return "", err
	}
	if _, err := r.ensureServiceRunning(); err != nil {
		return "", err
	}
	tStart := time.Now()
	if !r.UI.InfoPrompt("Шаг 7 — Сон / гибернация", "Переведите тестовый ПК в режим «Сон» или «Гибернация», подождите ~10 секунд, разбудите ПК и затем нажмите OK.") {
		return "", errors.New("отменено пользователем")
	}
	elapsed := time.Since(tStart).Round(time.Second).Seconds()
	ctl, _ := waitPoolUp("pool1", 25*time.Second)
	vb, _ := wfp.NewManager().VerifyBarriers()
	p1 := runAutoProbe(r.p1Probe(), []string{"--host", "api.ipify.org", "--port", "80", "--retry-seconds=15", "--expect-pool=pool1"}, filepath.Join(r.LabDir, "t7-p1.json"), 40*time.Second)
	p2 := runAutoProbe(r.p2Probe(), []string{"--host", "api.ipify.org", "--port", "80", "--retry-seconds=15", "--expect-pool=pool2", "--test-tun-bind"}, filepath.Join(r.LabDir, "t7-p2.json"), 40*time.Second)

	passed := ctl != nil && probeBool(p1, "http_ok") && probeString(p1, "local_ip") == "10.240.0.2" && probeBool(p2, "http_ok") && !probeBool(p2, "bind_tun_attempt_ok")
	r.Journal.mu.Lock()
	r.Journal.Report.Test07SleepWake = map[string]any{
		"passed":              passed,
		"wall_seconds_slept":  elapsed,
		"controller_status":   ctl,
		"barriers_after_wake": vb,
		"pool1_after_wake":    p1,
		"pool2_after_wake":    p2,
	}
	_ = r.Journal.SaveLocked()
	r.Journal.mu.Unlock()
	if !passed {
		return "", errors.New("туннель или изоляция не восстановились после сна")
	}
	return fmt.Sprintf("OK (восстановлено после паузы %.0f с)", elapsed), nil
}

func (r *StandRunner) runStep8UiChecklist() (string, error) {
	if err := r.requireStaged(); err != nil {
		return "", err
	}
	if _, err := r.ensureServiceRunning(); err != nil {
		return "", err
	}
	srcUI := filepath.Join(r.BinDir, "snc-ui.exe")
	if !fileMissing(srcUI) {
		_ = copyFile(srcUI, r.uiExe())
	}
	cmd := exec.Command(r.uiExe(), "--policy="+r.policyPath(), "--service-exe="+r.svcExe())
	if err := cmd.Start(); err != nil {
		return "", fmt.Errorf("не удалось запустить snc-ui.exe: %w", err)
	}
	defer func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
			_, _ = cmd.Process.Wait()
		}
		ensurePoolResumed("pool1")
	}()

	c1 := r.UI.YesNoPrompt("Визуальная проверка GUI (1/4)", "В открывшемся окне snc-ui.exe отображаются статусы WFP (BOOTTIME/PERSISTENT/TUNNEL) и активный pool1 UP?")
	c2 := r.UI.YesNoPrompt("Визуальная проверка GUI (2/4)", "Кнопки «Стоп пула» и «Старт пула» работают корректно?")
	c3 := r.UI.YesNoPrompt("Визуальная проверка GUI (3/4)", "При сворачивании окно уходит в трей (иконка у часов или под стрелкой «^» скрытых значков), а клик/двойной клик по ней возвращает окно?")
	c4 := r.UI.YesNoPrompt("Визуальная проверка GUI (4/4)", "Весь русский текст и кнопки читаются без наложений и обрезаний?")

	passed := c1 && c2 && c3 && c4
	r.Journal.mu.Lock()
	r.Journal.Report.Test08UI = map[string]any{
		"passed":             passed,
		"status_visible":     c1,
		"pool_buttons_work":  c2,
		"tray_minimize_work": c3,
		"layout_readable":    c4,
	}
	_ = r.Journal.SaveLocked()
	r.Journal.mu.Unlock()
	if !passed {
		return "", errors.New("пользователь отметил замечания в визуальной проверке GUI")
	}
	return "OK (все 4 пункта чек-листа GUI подтверждены)", nil
}

func (r *StandRunner) runStep9RebootT10() (string, error) {
	if err := r.requireStaged(); err != nil {
		return "", err
	}
	nowUnix := time.Now().Unix()
	bootUnix := currentBootApproxUnix()

	if r.Journal.State.PreRebootWallUnix == 0 {
		if _, err := r.ensureServiceRunning(); err != nil {
			return "", err
		}
		r.Journal.mu.Lock()
		r.Journal.State.PreRebootWallUnix = nowUnix
		_ = r.Journal.SaveLocked()
		r.Journal.mu.Unlock()
		r.emit("Зафиксировано состояние ДО перезагрузки. Перезагрузите Windows, затем снова откройте SNC-TestStand.exe и запустите Шаг 9.")
		_ = r.UI.InfoPrompt("Шаг 9 — Требуется перезагрузка", "Состояние сохранено.\n\n1) Перезагрузите тестовый ПК (Пуск -> Перезагрузка).\n2) После входа в Windows снова запустите SNC-TestStand.exe.\n3) Повторно выберите Шаг 9 и нажмите «Выполнить».")
		return "Ожидается перезагрузка ПК пользователем", nil
	}

	if bootUnix < r.Journal.State.PreRebootWallUnix-5 {
		return "", errors.New("перезагрузка Windows ещё не выполнялась (сделайте Перезагрузку и затем повторите Шаг 9)")
	}

	ctl, err := waitPoolUp("pool1", 25*time.Second)
	vb, _ := wfp.NewManager().VerifyBarriers()
	svcRun := isServiceRunning("SNCNetworkController")
	p1 := runAutoProbe(r.p1Probe(), []string{"--host", "api.ipify.org", "--port", "80", "--retry-seconds=15", "--expect-pool=pool1"}, filepath.Join(r.LabDir, "t9-p1.json"), 40*time.Second)
	p2 := runAutoProbe(r.p2Probe(), []string{"--host", "api.ipify.org", "--port", "80", "--retry-seconds=15", "--expect-pool=pool2", "--test-tun-bind"}, filepath.Join(r.LabDir, "t9-p2.json"), 40*time.Second)

	passed := svcRun && ctl != nil && vb != nil && vb.BootTimeFilters > 0 && vb.PersistentFilters > 0 && probeBool(p1, "http_ok") && probeString(p1, "local_ip") == "10.240.0.2" && probeBool(p2, "http_ok") && !probeBool(p2, "bind_tun_attempt_ok")
	if err != nil {
		passed = false
	}
	r.Journal.mu.Lock()
	r.Journal.Report.Test09RebootT10 = map[string]any{
		"passed":               passed,
		"service_auto_started": svcRun,
		"controller_status":    ctl,
		"barriers_after":       vb,
		"pool1_after":          p1,
		"pool2_after":          p2,
	}
	r.Journal.State.PreRebootWallUnix = 0
	_ = r.Journal.SaveLocked()
	r.Journal.mu.Unlock()
	if !passed {
		return "", errors.New("после перезагрузки автозапуск или барьеры не подтвердились")
	}
	return "OK (служба и барьеры восстановились после перезагрузки)", nil
}

func (r *StandRunner) runStep10Uninstall() (string, error) {
	r.emit("=== [10] Чистое удаление службы и только SNC WFP-барьеров (D09) ===")
	exe := r.svcExe()
	if fileMissing(exe) {
		exe = filepath.Join(r.BinDir, "snc-service.exe")
	}
	uOut, uErr := runHiddenCmd(exe, "--mode=uninstall", "--remove-barrier")
	vb, _ := wfp.NewManager().VerifyBarriers()
	svcGone := !serviceExists("SNCNetworkController")
	mpsRun := isServiceRunning("MpsSvc")
	probeExe := r.p1Probe()
	if fileMissing(probeExe) {
		probeExe = filepath.Join(r.BinDir, "snc-probe.exe")
	}
	directAfter := invokeProbe(probeExe, "--host", "api.ipify.org", "--port", "80", "--retry-seconds=0")
	time.Sleep(300 * time.Millisecond)
	_ = os.RemoveAll(r.LabDir)

	passed := uErr == nil && svcGone && vb != nil && vb.TotalSNCFilters == 0 && !vb.ProviderPresent && mpsRun && probeBool(directAfter, "http_ok")
	r.Journal.mu.Lock()
	r.Journal.Report.Test10Uninstall = map[string]any{
		"passed":                  passed,
		"uninstall_output":        SanitizeText(strings.TrimSpace(uOut), r.Journal.State.SensitiveIPs),
		"service_absent_after":    svcGone,
		"barriers_after":          vb,
		"mpssvc_running":          mpsRun,
		"unshielded_direct_after": directAfter,
	}
	_ = r.Journal.SaveLocked()
	r.Journal.mu.Unlock()
	if !passed {
		return "", fmt.Errorf("удаление неполное (filters=%v, svcGone=%v, mpsRun=%v)", vb, svcGone, mpsRun)
	}
	return "OK (служба удалена, WFP=0, MpsSvc=Running)", nil
}

func (r *StandRunner) requireStaged() error {
	if fileMissing(r.svcExe()) || fileMissing(r.policyPath()) || fileMissing(r.dpapi1Path()) {
		return errors.New("сначала выполните Шаг 0 (подготовка стенда) и вставьте VPN-ключ")
	}
	return nil
}

func ensurePoolResumed(poolID string) bool {
	st, err := ipc.SendControlCommand(ipc.ControlRequest{Cmd: "status"}, 2*time.Second)
	if err != nil || !st.OK {
		return false
	}
	for _, p := range st.Pools {
		if strings.EqualFold(p.ID, poolID) && p.Paused {
			_, _ = ipc.SendControlCommand(ipc.ControlRequest{Cmd: "start-pool", PoolID: poolID}, 15*time.Second)
			return true
		}
	}
	return false
}

func (r *StandRunner) ensureServiceRunning() (*ipc.ControlResponse, error) {
	if !serviceExists("SNCNetworkController") {
		out, err := runHiddenCmd(r.svcExe(), "--mode=install", "--policy="+r.policyPath(), "--vless-dpapi-file="+r.dpapi1Path())
		if err != nil {
			return nil, fmt.Errorf("install службы ошибка: %v (%s)", err, SanitizeText(out, r.Journal.State.SensitiveIPs))
		}
	}
	if !isServiceRunning("SNCNetworkController") {
		if err := startServiceWait("SNCNetworkController", 15*time.Second); err != nil {
			return nil, err
		}
	}
	if ensurePoolResumed("pool1") {
		r.emit("Пул pool1 был на паузе — отправлена команда start-pool...")
	}
	ctl, err := waitPoolUp("pool1", 25*time.Second)
	if err != nil {
		return nil, err
	}
	return ctl, nil
}

func buildEdgeBatchScript(edgeExe, profDir, targetURL, outTxt, errTxt string, addNoDeElevate bool) string {
	extra := ""
	if addNoDeElevate {
		extra = "--do-not-de-elevate "
	}
	return fmt.Sprintf(
		"@echo off\r\n\"%s\" --headless=new --disable-gpu --disable-background-networking --no-first-run --no-default-browser-check %s\"--user-data-dir=%s\" --dump-dom \"%s\" > \"%s\" 2> \"%s\"\r\nexit /b %%ERRORLEVEL%%\r\n",
		edgeExe, extra, profDir, targetURL, outTxt, errTxt,
	)
}

func launchCmdDeElevated(cmdExe, cmdLine, workDir string, job windows.Handle) (windows.Handle, error) {
	hwnd, _, _ := procGetShellWindow.Call()
	if hwnd == 0 {
		return 0, errors.New("GetShellWindow returned 0")
	}
	var shellPID uint32
	_, _, _ = procGetWindowThreadProcessId.Call(hwnd, uintptr(unsafe.Pointer(&shellPID)))
	if shellPID == 0 {
		return 0, errors.New("explorer PID not found")
	}
	hShell, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, shellPID)
	if err != nil {
		return 0, fmt.Errorf("OpenProcess(explorer): %w", err)
	}
	defer windows.CloseHandle(hShell)

	var hShellTok windows.Token
	if err := windows.OpenProcessToken(hShell, windows.TOKEN_DUPLICATE, &hShellTok); err != nil {
		return 0, fmt.Errorf("OpenProcessToken(explorer): %w", err)
	}
	defer hShellTok.Close()

	var hPrimary windows.Token
	access := uint32(windows.TOKEN_ASSIGN_PRIMARY | windows.TOKEN_DUPLICATE | windows.TOKEN_QUERY | windows.TOKEN_ADJUST_DEFAULT | windows.TOKEN_ADJUST_SESSIONID)
	if err := windows.DuplicateTokenEx(hShellTok, access, nil, windows.SecurityImpersonation, windows.TokenPrimary, &hPrimary); err != nil {
		return 0, fmt.Errorf("DuplicateTokenEx: %w", err)
	}
	defer hPrimary.Close()

	exePtr, err := windows.UTF16PtrFromString(cmdExe)
	if err != nil {
		return 0, err
	}
	cmdLinePtr, err := windows.UTF16PtrFromString(cmdLine)
	if err != nil {
		return 0, err
	}
	dirPtr, err := windows.UTF16PtrFromString(workDir)
	if err != nil {
		return 0, err
	}

	var si windows.StartupInfo
	si.Cb = uint32(unsafe.Sizeof(si))
	si.Flags = windows.STARTF_USESHOWWINDOW
	si.ShowWindow = windows.SW_HIDE
	var pi windows.ProcessInformation

	r1, _, callErr := procCreateProcessWithTokenW.Call(
		uintptr(hPrimary),
		0,
		uintptr(unsafe.Pointer(exePtr)),
		uintptr(unsafe.Pointer(cmdLinePtr)),
		uintptr(windows.CREATE_NO_WINDOW|windows.CREATE_SUSPENDED),
		0,
		uintptr(unsafe.Pointer(dirPtr)),
		uintptr(unsafe.Pointer(&si)),
		uintptr(unsafe.Pointer(&pi)),
	)
	if r1 == 0 {
		return 0, fmt.Errorf("CreateProcessWithTokenW: %v", callErr)
	}
	if job != 0 {
		_ = windows.AssignProcessToJobObject(job, pi.Process)
	}
	_, _ = windows.ResumeThread(pi.Thread)
	_ = windows.CloseHandle(pi.Thread)
	return pi.Process, nil
}

func (r *StandRunner) runEdgeDump(edgeExe, targetURL, tag string) map[string]any {
	profDir := filepath.Join(os.TempDir(), fmt.Sprintf("SNC-Edge-%s-%d", tag, time.Now().UnixNano()))
	_ = os.MkdirAll(profDir, 0755)
	defer os.RemoveAll(profDir)

	outTxt := filepath.Join(profDir, "edge-out.txt")
	errTxt := filepath.Join(profDir, "edge-err.txt")
	runBat := filepath.Join(profDir, "run.cmd")
	cmdExe := `C:\Windows\System32\cmd.exe`

	if err := os.WriteFile(runBat, []byte(buildEdgeBatchScript(edgeExe, profDir, targetURL, outTxt, errTxt, false)), 0644); err != nil {
		return map[string]any{"url": targetURL, "exit_code": -1, "error": err.Error()}
	}

	txB, rxB := getTunOctets("SNC-Pool1-TUN")
	job, jobErr := windows.CreateJobObject(nil, nil)
	if jobErr == nil {
		var limit windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
		limit.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
		_, _ = windows.SetInformationJobObject(
			job,
			windows.JobObjectExtendedLimitInformation,
			uintptr(unsafe.Pointer(&limit)),
			uint32(unsafe.Sizeof(limit)),
		)
	} else {
		job = 0
	}

	exitCode := -1
	inTime := false
	deElevated := false
	deElevateErr := ""

	cmdLine := fmt.Sprintf(`"%s" /d /c "%s"`, cmdExe, runBat)
	if hProc, err := launchCmdDeElevated(cmdExe, cmdLine, profDir, job); err == nil {
		deElevated = true
		waitRes, _ := windows.WaitForSingleObject(hProc, 25000)
		if waitRes == windows.WAIT_OBJECT_0 {
			inTime = true
			var ec uint32
			if windows.GetExitCodeProcess(hProc, &ec) == nil {
				exitCode = int(ec)
			}
		}
		_ = windows.CloseHandle(hProc)
	} else {
		deElevateErr = err.Error()
		_ = os.WriteFile(runBat, []byte(buildEdgeBatchScript(edgeExe, profDir, targetURL, outTxt, errTxt, true)), 0644)
		cmd := exec.Command(cmdExe, "/d", "/c", runBat)
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
		if err := cmd.Start(); err != nil {
			if job != 0 {
				_ = windows.TerminateJobObject(job, 1)
				_ = windows.CloseHandle(job)
			}
			return map[string]any{"url": targetURL, "exit_code": -1, "launched_deelevated": false, "deelevate_error": deElevateErr, "error": err.Error()}
		}
		if job != 0 && cmd.Process != nil {
			if procH, pErr := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(cmd.Process.Pid)); pErr == nil {
				_ = windows.AssignProcessToJobObject(job, procH)
				_ = windows.CloseHandle(procH)
			}
		}
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		select {
		case wErr := <-done:
			inTime = true
			if wErr == nil {
				exitCode = 0
			} else if ee, ok := wErr.(*exec.ExitError); ok {
				exitCode = ee.ExitCode()
			}
		case <-time.After(25 * time.Second):
			if job != 0 {
				_ = windows.TerminateJobObject(job, 1)
			} else if cmd.Process != nil {
				_ = cmd.Process.Kill()
			}
		}
	}

	if job != 0 {
		_ = windows.TerminateJobObject(job, 0)
		_ = windows.CloseHandle(job)
	}
	time.Sleep(250 * time.Millisecond)
	txA, rxA := getTunOctets("SNC-Pool1-TUN")

	outBytes, _ := os.ReadFile(outTxt)
	errBytes, _ := os.ReadFile(errTxt)
	stdout := string(outBytes)
	ipRe := regexp.MustCompile(`\b((?:\d{1,3}\.){3}\d{1,3})\b`)
	m := ipRe.FindStringSubmatch(stdout)
	sawIP := len(m) > 1
	ipHash := ""
	if sawIP {
		ipHash = Sha256Hex(m[1])
	}
	stdoutTail := ipRe.ReplaceAllString(strings.TrimSpace(stdout), "[redacted-ext-ip]")
	stdoutTail = SanitizeText(stdoutTail, r.Journal.State.SensitiveIPs)
	if len(stdoutTail) > 300 {
		stdoutTail = stdoutTail[:300]
	}
	errTail := SanitizeText(strings.TrimSpace(string(errBytes)), r.Journal.State.SensitiveIPs)
	if len(errTail) > 400 {
		errTail = errTail[:400]
	}
	return map[string]any{
		"url":                 targetURL,
		"launched_deelevated": deElevated,
		"deelevate_error":     deElevateErr,
		"completed_in_time":   inTime,
		"exit_code":           exitCode,
		"stdout_len":          len(stdout),
		"stdout_tail":         stdoutTail,
		"saw_html_tag":        strings.Contains(strings.ToLower(stdout), "<html") || strings.Contains(strings.ToLower(stdout), "<body"),
		"saw_external_ipv4":   sawIP,
		"external_ip_hash":    ipHash,
		"tun_tx_delta_bytes":  int64(txA - txB),
		"tun_rx_delta_bytes":  int64(rxA - rxB),
		"err_tail":            errTail,
	}
}

func runAutoProbe(exe string, args []string, outFile string, timeout time.Duration) map[string]any {
	_ = os.Remove(outFile)
	fullArgs := append(append([]string(nil), args...), "--out-file="+outFile)
	cmd := exec.Command(exe, fullArgs...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	var outB, errB bytes.Buffer
	cmd.Stdout = &outB
	cmd.Stderr = &errB
	if err := cmd.Start(); err != nil {
		return map[string]any{"_probe_missing": true, "error": err.Error()}
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case <-done:
	case <-time.After(timeout):
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		return map[string]any{"_probe_missing": true, "timed_out": true}
	}
	if raw, err := os.ReadFile(outFile); err == nil {
		var m map[string]any
		if json.Unmarshal(raw, &m) == nil {
			return m
		}
	}
	var m map[string]any
	if json.Unmarshal(outB.Bytes(), &m) == nil {
		return m
	}
	return map[string]any{"_probe_missing": true, "stderr": errB.String()}
}

func invokeProbe(exe string, args ...string) map[string]any {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, _ := cmd.CombinedOutput()
	if ctx.Err() == context.DeadlineExceeded {
		return map[string]any{"timed_out": true}
	}
	var m map[string]any
	if json.Unmarshal(out, &m) == nil {
		return m
	}
	return map[string]any{"parse_error": string(out)}
}

func runHiddenCmdTimeout(timeout time.Duration, exe string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.CombinedOutput()
	if ctx.Err() == context.DeadlineExceeded {
		return string(out), fmt.Errorf("таймаут команды %s (%s): %w", filepath.Base(exe), timeout, ctx.Err())
	}
	return string(out), err
}

func runHiddenCmd(exe string, args ...string) (string, error) {
	return runHiddenCmdTimeout(45*time.Second, exe, args...)
}

func copyFile(src, dst string) error {
	srcInfo, err := os.Stat(src)
	if err != nil {
		return err
	}
	if dstInfo, dErr := os.Stat(dst); dErr == nil && !dstInfo.IsDir() {
		if dstInfo.Size() == srcInfo.Size() && dstInfo.ModTime().Equal(srcInfo.ModTime()) {
			return nil
		}
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0755)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(out, in)
	closeErr := out.Close()
	if copyErr != nil {
		return copyErr
	}
	if closeErr != nil {
		return closeErr
	}
	_ = os.Chtimes(dst, srcInfo.ModTime(), srcInfo.ModTime())
	return nil
}

func writeJSONFile(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0600)
}

func fileMissing(path string) bool {
	st, err := os.Stat(path)
	return err != nil || st.IsDir()
}

func resolveHostIPv4(host string) ([]string, error) {
	return resolveHostIPv4Timeout(host, 8*time.Second)
}

func resolveHostIPv4Timeout(host string, timeout time.Duration) ([]string, error) {
	trimmed := strings.TrimSpace(host)
	if ip := net.ParseIP(trimmed); ip != nil && ip.To4() != nil {
		return []string{ip.To4().String()}, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, trimmed)
	if err != nil {
		return nil, fmt.Errorf("DNS разрешение сервера не удалось: %w", err)
	}
	var out []string
	seen := make(map[string]bool)
	for _, a := range addrs {
		if v4 := a.IP.To4(); v4 != nil {
			s := v4.String()
			if !seen[s] {
				seen[s] = true
				out = append(out, s)
			}
		}
	}
	if len(out) == 0 {
		return nil, errors.New("не найдено IPv4 адресов сервера")
	}
	return out, nil
}

func detectEdgePath() string {
	for _, p := range []string{
		`C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`,
		`C:\Program Files\Microsoft\Edge\Application\msedge.exe`,
	} {
		if !fileMissing(p) {
			return p
		}
	}
	return ""
}

func queryServiceState(name string) (exists bool, running bool) {
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return false, false
	}
	defer windows.CloseServiceHandle(scm)

	namePtr, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return false, false
	}
	hSvc, err := windows.OpenService(scm, namePtr, windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return false, false
	}
	defer windows.CloseServiceHandle(hSvc)

	var st windows.SERVICE_STATUS
	if err := windows.QueryServiceStatus(hSvc, &st); err != nil {
		return true, false
	}
	return true, st.CurrentState == windows.SERVICE_RUNNING
}

func serviceExists(name string) bool {
	exists, _ := queryServiceState(name)
	return exists
}

func isServiceRunning(name string) bool {
	_, running := queryServiceState(name)
	return running
}

func startServiceWait(name string, timeout time.Duration) error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(name)
	if err != nil {
		return err
	}
	defer s.Close()
	if err := s.Start(); err != nil {
		return err
	}
	dl := time.Now().Add(timeout)
	for time.Now().Before(dl) {
		if st, qErr := s.Query(); qErr == nil && st.State == svc.Running {
			return nil
		}
		time.Sleep(250 * time.Millisecond)
	}
	return fmt.Errorf("служба %s не перешла в Running", name)
}

func stopServiceIfRunning(name string) error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(name)
	if err != nil {
		return nil
	}
	defer s.Close()
	st, err := s.Query()
	if err == nil && st.State != svc.Stopped {
		_, _ = s.Control(svc.Stop)
		dl := time.Now().Add(15 * time.Second)
		for time.Now().Before(dl) {
			if st2, qErr := s.Query(); qErr != nil || st2.State == svc.Stopped {
				break
			}
			time.Sleep(250 * time.Millisecond)
		}
	}
	return nil
}

func waitPoolUp(poolID string, timeout time.Duration) (*ipc.ControlResponse, error) {
	dl := time.Now().Add(timeout)
	for time.Now().Before(dl) {
		st, err := ipc.SendControlCommand(ipc.ControlRequest{Cmd: "status"}, 1500*time.Millisecond)
		if err == nil && st.OK {
			for _, p := range st.Pools {
				if strings.EqualFold(p.ID, poolID) && p.Up && p.XrayPID > 0 {
					return st, nil
				}
			}
		}
		time.Sleep(350 * time.Millisecond)
	}
	return nil, fmt.Errorf("таймаут ожидания пула %s", poolID)
}

func enableDebugPrivilege() {
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &tok); err != nil {
		return
	}
	defer tok.Close()

	privPtr, err := windows.UTF16PtrFromString("SeDebugPrivilege")
	if err != nil {
		return
	}
	var luid windows.LUID
	if err := windows.LookupPrivilegeValue(nil, privPtr, &luid); err != nil {
		return
	}
	tp := windows.Tokenprivileges{
		PrivilegeCount: 1,
		Privileges: [1]windows.LUIDAndAttributes{
			{Luid: luid, Attributes: windows.SE_PRIVILEGE_ENABLED},
		},
	}
	_ = windows.AdjustTokenPrivileges(tok, false, &tp, 0, nil, nil)
}

func killProcessByPID(pid uint32) error {
	if pid == 0 {
		return errors.New("нулевой PID процесса")
	}
	enableDebugPrivilege()
	h, err := windows.OpenProcess(windows.PROCESS_TERMINATE, false, pid)
	if err == nil {
		tErr := windows.TerminateProcess(h, 1)
		_ = windows.CloseHandle(h)
		if tErr == nil {
			return nil
		}
		err = tErr
	}
	out, tkErr := runHiddenCmdTimeout(10*time.Second, "taskkill.exe", "/F", "/PID", strconv.FormatUint(uint64(pid), 10))
	if tkErr == nil {
		return nil
	}
	return fmt.Errorf("OpenProcess/TerminateProcess: %v; taskkill: %v (%s)", err, tkErr, strings.TrimSpace(out))
}

func killProcessesByName(exeName string) {
	enableDebugPrivilege()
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
	for {
		if strings.EqualFold(windows.UTF16ToString(pe.ExeFile[:]), exeName) {
			if h, oErr := windows.OpenProcess(windows.PROCESS_TERMINATE, false, pe.ProcessID); oErr == nil {
				_ = windows.TerminateProcess(h, 1)
				_ = windows.CloseHandle(h)
			}
		}
		if windows.Process32Next(snap, &pe) != nil {
			break
		}
	}
}

func getTunOctets(ifName string) (uint64, uint64) {
	iface, err := net.InterfaceByName(ifName)
	if err != nil {
		return 0, 0
	}
	procCvt := iphlpapi.NewProc("ConvertInterfaceIndexToLuid")
	var luid uint64
	if r1, _, _ := procCvt.Call(uintptr(uint32(iface.Index)), uintptr(unsafe.Pointer(&luid))); r1 != 0 || luid == 0 {
		return 0, 0
	}
	var row [1360]byte
	*(*uint64)(unsafe.Pointer(&row[0])) = luid
	if r1, _, _ := procGetIfEntry2.Call(uintptr(unsafe.Pointer(&row[0]))); r1 != 0 {
		return 0, 0
	}
	rx := *(*uint64)(unsafe.Pointer(&row[1216]))
	tx := *(*uint64)(unsafe.Pointer(&row[1280]))
	return tx, rx
}

func currentBootApproxUnix() int64 {
	r1, _, _ := procGetTickCount64.Call()
	uptimeSec := int64(uint64(r1) / 1000)
	return time.Now().Unix() - uptimeSec
}

func collectHostEnvSnapshot() map[string]any {
	out, _ := runHiddenCmdTimeout(15*time.Second, "powershell.exe", "-NoProfile", "-Command",
		"[pscustomobject]@{OS=(Get-CimInstance Win32_OperatingSystem).Caption; Build=(Get-CimInstance Win32_OperatingSystem).BuildNumber; HVCI=((Get-CimInstance -Namespace root\\Microsoft\\Windows\\DeviceGuard -ClassName Win32_DeviceGuard -ErrorAction SilentlyContinue).SecurityServicesRunning -contains 2); BFE=[string](Get-Service BFE).Status; MpsSvc=[string](Get-Service MpsSvc).Status; WinDefend=[string](Get-Service WinDefend -ErrorAction SilentlyContinue).Status} | ConvertTo-Json -Compress")
	var m map[string]any
	if json.Unmarshal([]byte(strings.TrimSpace(out)), &m) == nil {
		return m
	}
	return map[string]any{"raw": strings.TrimSpace(out)}
}

func collectPhysicalNics() any {
	out, _ := runHiddenCmdTimeout(15*time.Second, "powershell.exe", "-NoProfile", "-Command",
		"@(Get-NetAdapter -Physical -ErrorAction SilentlyContinue | Select-Object Name,InterfaceDescription,DriverDescription,DriverVersion,Status,LinkSpeed) | ConvertTo-Json -Compress")
	var v any
	if json.Unmarshal([]byte(strings.TrimSpace(out)), &v) == nil {
		return v
	}
	return strings.TrimSpace(out)
}

func probeBool(m map[string]any, key string) bool {
	if m == nil {
		return false
	}
	b, _ := m[key].(bool)
	return b
}

func probeString(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	s, _ := m[key].(string)
	return s
}

func probeInt(m map[string]any, key string) int {
	if m == nil {
		return -1
	}
	switch v := m[key].(type) {
	case int:
		return v
	case float64:
		return int(v)
	case string:
		n, _ := strconv.Atoi(v)
		return n
	default:
		return -1
	}
}
