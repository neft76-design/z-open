//go:build windows

package main

import (
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"

	"github.com/vital/snc/core"
	"github.com/vital/snc/ipc"
	"golang.org/x/sys/windows"
)

const (
	wmDestroy     = 0x0002
	wmSize        = 0x0005
	wmCommand     = 0x0111
	wmTimer       = 0x0113
	wmLButtonUp   = 0x0202
	wmLButtonDbl  = 0x0203
	wmRButtonUp   = 0x0205
	wmAppTray     = 0x8001
	wmAppAsync    = 0x8002
	sizeMinimized = 1

	wsOverlappedWindow = 0x00CF0000
	wsVisible          = 0x10000000
	wsChild            = 0x40000000
	wsVScroll          = 0x00200000
	wsBorder           = 0x00800000
	wsTabStop          = 0x00010000

	esMultiline   = 0x0004
	esAutoVScroll = 0x0040
	esReadOnly    = 0x0800
	cbsDropDown   = 0x0003
	cbResetCont   = 0x014B
	cbAddString   = 0x0143
	cbGetCurSel   = 0x0147
	cbSetCurSel   = 0x014E
	bsPushButton  = 0x00000000
	wmSetFont     = 0x0030

	mbYesNo       = 0x00000004
	mbIconWarning = 0x00000030
	idYes         = 6

	nimAdd    = 0x00000000
	nimModify = 0x00000001
	nimDelete = 0x00000002
	nifMsg    = 0x00000001
	nifIcon   = 0x00000002
	nifTip    = 0x00000004
	nifInfo   = 0x00000010
	niifInfo  = 0x00000001

	ninSelect           = 0x0400
	ninBalloonUserClick = 0x0405

	msgfltAllow   = 1
	imageIcon     = 1
	lrDefaultSize = 0x0040
	lrShared      = 0x8000

	swRestore = 9
	swHide    = 0
)

const (
	idComboPool   = 100
	idEditStatus  = 101
	idBtnRefresh  = 201
	idBtnStartP   = 202
	idBtnStopP    = 203
	idBtnAddApp   = 204
	idBtnAddDir   = 205
	idBtnNewPool  = 206
	idBtnValidate = 207
	idBtnSvcStart = 208
	idBtnSvcStop  = 209
	idBtnCleanUn  = 210
)

var (
	user32   = windows.NewLazySystemDLL("user32.dll")
	gdi32    = windows.NewLazySystemDLL("gdi32.dll")
	comdlg32 = windows.NewLazySystemDLL("comdlg32.dll")
	shell32  = windows.NewLazySystemDLL("shell32.dll")
	kernel32 = windows.NewLazySystemDLL("kernel32.dll")

	procGetModuleHandleW          = kernel32.NewProc("GetModuleHandleW")
	procLoadIconW                 = user32.NewProc("LoadIconW")
	procLoadImageW                = user32.NewProc("LoadImageW")
	procLoadCursorW               = user32.NewProc("LoadCursorW")
	procRegisterClassExW          = user32.NewProc("RegisterClassExW")
	procRegisterWindowMessageW    = user32.NewProc("RegisterWindowMessageW")
	procChangeWindowMessageFilterEx = user32.NewProc("ChangeWindowMessageFilterEx")
	procCreateWindowExW           = user32.NewProc("CreateWindowExW")
	procDefWindowProcW   = user32.NewProc("DefWindowProcW")
	procShowWindow       = user32.NewProc("ShowWindow")
	procUpdateWindow     = user32.NewProc("UpdateWindow")
	procGetMessageW      = user32.NewProc("GetMessageW")
	procTranslateMessage = user32.NewProc("TranslateMessage")
	procDispatchMessageW = user32.NewProc("DispatchMessageW")
	procPostQuitMessage  = user32.NewProc("PostQuitMessage")
	procPostMessageW     = user32.NewProc("PostMessageW")
	procSendMessageW     = user32.NewProc("SendMessageW")
	procSetTimer         = user32.NewProc("SetTimer")
	procKillTimer        = user32.NewProc("KillTimer")
	procSetWindowTextW   = user32.NewProc("SetWindowTextW")
	procSetForegroundWnd = user32.NewProc("SetForegroundWindow")
	procMessageBoxW      = user32.NewProc("MessageBoxW")
	procCreateFontW      = gdi32.NewProc("CreateFontW")
	procGetOpenFileNameW = comdlg32.NewProc("GetOpenFileNameW")
	procShellNotifyIconW = shell32.NewProc("Shell_NotifyIconW")
)

type wndClassExW struct {
	cbSize        uint32
	style         uint32
	lpfnWndProc   uintptr
	cbClsExtra    int32
	cbWndExtra    int32
	hInstance     uintptr
	hIcon         uintptr
	hCursor       uintptr
	hbrBackground uintptr
	lpszMenuName  *uint16
	lpszClassName *uint16
	hIconSm       uintptr
}

type point struct{ x, y int32 }

type msgStruct struct {
	hwnd     uintptr
	message  uint32
	wParam   uintptr
	lParam   uintptr
	time     uint32
	pt       point
	lPrivate uint32
}

type openFileNameW struct {
	lStructSize       uint32
	hwndOwner         uintptr
	hInstance         uintptr
	lpstrFilter       *uint16
	lpstrCustomFilter *uint16
	nMaxCustFilter    uint32
	nFilterIndex      uint32
	lpstrFile         *uint16
	nMaxFile          uint32
	lpstrFileTitle    *uint16
	nMaxFileTitle     uint32
	lpstrInitialDir   *uint16
	lpstrTitle        *uint16
	flags             uint32
	nFileOffset       uint16
	nFileExtension    uint16
	lpstrDefExt       *uint16
	lCustData         uintptr
	lpfnHook          uintptr
	lpTemplateName    *uint16
	pvReserved        uintptr
	dwReserved        uint32
	flagsEx           uint32
}

type notifyIconDataW struct {
	cbSize           uint32
	hWnd             uintptr
	uID              uint32
	uFlags           uint32
	uCallbackMessage uint32
	hIcon            uintptr
	szTip            [128]uint16
	dwState          uint32
	dwStateMask      uint32
	szInfo           [256]uint16
	uVersion         uint32
	szInfoTitle      [64]uint16
	dwInfoFlags      uint32
	guidItem         windows.GUID
	hBalloonIcon     uintptr
}

type uiApp struct {
	hwnd       uintptr
	hInst      uintptr
	hIcon      uintptr
	hFont      uintptr
	comboHwnd  uintptr
	statusHwnd uintptr

	policyPath string
	serviceExe string

	mu               sync.Mutex
	lastMsg          string
	trayDiag         string
	pol              *core.PoolPolicy
	trayOn           bool
	wmTaskbarCreated uint32
	logMu            sync.Mutex
	logPath          string
}

var app uiApp

func uiLog(format string, args ...any) {
	if app.logPath == "" {
		return
	}
	line := fmt.Sprintf("[%s] %s\r\n", time.Now().Format("15:04:05.000"), fmt.Sprintf(format, args...))
	app.logMu.Lock()
	defer app.logMu.Unlock()
	if f, err := os.OpenFile(app.logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644); err == nil {
		_, _ = f.WriteString(line)
		_ = f.Close()
	}
}

func main() {
	runtime.LockOSThread()
	defaultPolicy := `C:\Program Files\SNC\policy.json`
	exe, _ := os.Executable()
	exeDir := filepath.Dir(exe)
	app.logPath = filepath.Join(exeDir, "snc-ui.log")
	if _, err := os.Stat(filepath.Join(exeDir, "policy.json")); err == nil {
		defaultPolicy = filepath.Join(exeDir, "policy.json")
	}
	defaultSvc := filepath.Join(exeDir, "snc-service.exe")

	polFlag := flag.String("policy", defaultPolicy, "path to PoolPolicy JSON")
	svcFlag := flag.String("service-exe", defaultSvc, "path to snc-service.exe")
	flag.Parse()

	app.policyPath = *polFlag
	app.serviceExe = *svcFlag

	hInst, _, _ := procGetModuleHandleW.Call(0)
	app.hInst = hInst
	app.hIcon, _, _ = procLoadImageW.Call(0, 32518, imageIcon, 0, 0, lrDefaultSize|lrShared) // IDI_SHIELD
	if app.hIcon == 0 {
		app.hIcon, _, _ = procLoadIconW.Call(0, 32518)
	}
	if app.hIcon == 0 {
		app.hIcon, _, _ = procLoadIconW.Call(0, 32516)
	}
	if app.hIcon == 0 {
		app.hIcon, _, _ = procLoadIconW.Call(0, 32512) // IDI_APPLICATION
	}
	hCursor, _, _ := procLoadCursorW.Call(0, 32512)
	tbMsgPtr, _ := windows.UTF16PtrFromString("TaskbarCreated")
	tbMsg, _, _ := procRegisterWindowMessageW.Call(uintptr(unsafe.Pointer(tbMsgPtr)))
	app.wmTaskbarCreated = uint32(tbMsg)

	clsName, _ := windows.UTF16PtrFromString("SNCControlUIWindow")
	wndTitle, _ := windows.UTF16PtrFromString("Secure Network Controller - D28 Control Panel")

	wc := wndClassExW{
		cbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
		lpfnWndProc:   windows.NewCallback(wndProc),
		hInstance:     hInst,
		hIcon:         app.hIcon,
		hCursor:       hCursor,
		hbrBackground: 6, // COLOR_WINDOW + 1
		lpszClassName: clsName,
		hIconSm:       app.hIcon,
	}
	procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))

	hwnd, _, _ := procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(clsName)),
		uintptr(unsafe.Pointer(wndTitle)),
		wsOverlappedWindow|wsVisible,
		120, 100, 860, 560,
		0, 0, hInst, 0,
	)
	app.hwnd = hwnd
	uipiOk := allowTrayMessagesThroughUIPI(hwnd, app.wmTaskbarCreated)
	uiLog("startup pid=%d hwnd=%#x hIcon=%#x wmTaskbarCreated=%#x uipiOk=%v", os.Getpid(), hwnd, app.hIcon, app.wmTaskbarCreated, uipiOk)
	createControls(hwnd)
	addTrayIcon(hwnd)
	app.reloadAndRefreshAsync()
	procSetTimer.Call(hwnd, 1, 2000, 0)

	procShowWindow.Call(hwnd, 5)
	procUpdateWindow.Call(hwnd)

	var m msgStruct
	for {
		ret, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(ret) <= 0 {
			break
		}
		procTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
		procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
	}
}

func createControls(hwnd uintptr) {
	fontName, _ := windows.UTF16PtrFromString("Consolas")
	app.hFont, _, _ = procCreateFontW.Call(uintptr(^uint32(15) + 1), 0, 0, 0, 400, 0, 0, 0, 1, 0, 0, 0, 0, uintptr(unsafe.Pointer(fontName)))

	clsCombo, _ := windows.UTF16PtrFromString("COMBOBOX")
	app.comboHwnd, _, _ = procCreateWindowExW.Call(0, uintptr(unsafe.Pointer(clsCombo)), 0,
		wsChild|wsVisible|wsTabStop|cbsDropDown, 12, 12, 150, 140, hwnd, idComboPool, app.hInst, 0)
	procSendMessageW.Call(app.comboHwnd, wmSetFont, app.hFont, 1)

	makeBtn := func(id uintptr, text string, x, y, w, h int) {
		clsBtn, _ := windows.UTF16PtrFromString("BUTTON")
		txtPtr, _ := windows.UTF16PtrFromString(text)
		b, _, _ := procCreateWindowExW.Call(0, uintptr(unsafe.Pointer(clsBtn)), uintptr(unsafe.Pointer(txtPtr)),
			wsChild|wsVisible|wsTabStop|bsPushButton, uintptr(x), uintptr(y), uintptr(w), uintptr(h), hwnd, id, app.hInst, 0)
		procSendMessageW.Call(b, wmSetFont, app.hFont, 1)
	}

	makeBtn(idBtnRefresh, "Обновить", 172, 12, 95, 28)
	makeBtn(idBtnStartP, "Старт пула", 275, 12, 105, 28)
	makeBtn(idBtnStopP, "Стоп пула", 388, 12, 105, 28)
	makeBtn(idBtnAddApp, "Добавить в пул", 501, 12, 150, 28)
	makeBtn(idBtnAddDir, "В DIRECT", 659, 12, 170, 28)

	makeBtn(idBtnNewPool, "Новый VPN-пул (+TUN)", 12, 48, 180, 28)
	makeBtn(idBtnValidate, "Проверить конфиг", 200, 48, 155, 28)
	makeBtn(idBtnSvcStart, "Старт службы", 363, 48, 130, 28)
	makeBtn(idBtnSvcStop, "Стоп службы", 501, 48, 130, 28)
	makeBtn(idBtnCleanUn, "Удалить (+WFP)", 639, 48, 190, 28)

	clsEdit, _ := windows.UTF16PtrFromString("EDIT")
	app.statusHwnd, _, _ = procCreateWindowExW.Call(0, uintptr(unsafe.Pointer(clsEdit)), 0,
		wsChild|wsVisible|wsBorder|wsVScroll|esMultiline|esAutoVScroll|esReadOnly,
		12, 86, 818, 420, hwnd, idEditStatus, app.hInst, 0)
	procSendMessageW.Call(app.statusHwnd, wmSetFont, app.hFont, 1)
}

func wndProc(hwnd uintptr, msg uint32, wParam, lParam uintptr) uintptr {
	if app.wmTaskbarCreated != 0 && msg == app.wmTaskbarCreated {
		uiLog("wmTaskbarCreated received; re-adding tray icon")
		addTrayIcon(hwnd)
		return 0
	}
	switch msg {
	case wmTimer:
		app.reloadAndRefreshAsync()
		return 0
	case wmAppAsync:
		app.renderCurrent()
		return 0
	case wmSize:
		if wParam == sizeMinimized {
			if ensureTrayIcon(hwnd) {
				procShowWindow.Call(hwnd, swHide)
				showTrayMinimizeBalloon(hwnd)
				uiLog("wmSize: minimized to tray")
			} else {
				uiLog("wmSize: tray icon not active, keeping taskbar button")
			}
			return 0
		}
	case wmAppTray:
		msgCode := uint32(lParam)
		if msgCode == wmLButtonDbl || msgCode == wmLButtonUp || msgCode == wmRButtonUp || msgCode == ninSelect || msgCode == ninBalloonUserClick {
			uiLog("wmAppTray: callback lParam=%#x -> restoring window", msgCode)
			procShowWindow.Call(hwnd, swRestore)
			procSetForegroundWnd.Call(hwnd)
			return 0
		}
	case wmCommand:
		id := uint16(wParam & 0xFFFF)
		switch id {
		case idBtnRefresh:
			app.reloadAndRefreshAsync()
		case idBtnStartP:
			pid := app.selectedPoolID()
			app.runPipeAction("start-pool", pid)
		case idBtnStopP:
			pid := app.selectedPoolID()
			app.runPipeAction("stop-pool", pid)
		case idBtnAddApp:
			if exe := pickExeDialog(hwnd, "Выберите .exe для выбранного VPN-пула"); exe != "" {
				app.modifyPolicyAndSave(func(pol *core.PoolPolicy) (string, error) {
					pid := app.selectedPoolID()
					if err := assignAppToPool(pol, pid, exe); err != nil {
						return "", err
					}
					return fmt.Sprintf("Назначено %s -> %s (обновите барьеры перезапуском службы)", filepath.Base(exe), pid), nil
				})
			}
		case idBtnAddDir:
			if exe := pickExeDialog(hwnd, "Выберите .exe для DIRECT-пула"); exe != "" {
				app.modifyPolicyAndSave(func(pol *core.PoolPolicy) (string, error) {
					if err := assignAppToPool(pol, "direct", exe); err != nil {
						return "", err
					}
					return fmt.Sprintf("Назначено %s -> DIRECT", filepath.Base(exe)), nil
				})
			}
		case idBtnNewPool:
			if exe := pickExeDialog(hwnd, "Выберите первый .exe для нового VPN-пула"); exe != "" {
				app.modifyPolicyAndSave(func(pol *core.PoolPolicy) (string, error) {
					spec, err := addExtraPoolSpec(pol, exe)
					if err != nil {
						return "", err
					}
					return fmt.Sprintf("Создан пул %s (%s, %s)", spec.ID, spec.Tun.Name, spec.Tun.AddressCIDR), nil
				})
			}
		case idBtnValidate:
			app.runServiceAction("--mode=validate-config", "--policy="+app.policyPath)
		case idBtnSvcStart:
			app.runSystemAction("sc.exe", "start", "SNCNetworkController")
		case idBtnSvcStop:
			app.runSystemAction("sc.exe", "stop", "SNCNetworkController")
		case idBtnCleanUn:
			if confirmCleanUninstall(hwnd) {
				app.runServiceAction("--mode=uninstall", "--remove-barrier")
			}
		}
		return 0
	case wmDestroy:
		uiLog("wmDestroy: shutting down")
		procKillTimer.Call(hwnd, 1)
		removeTrayIcon(hwnd)
		procPostQuitMessage.Call(0)
		return 0
	}
	ret, _, _ := procDefWindowProcW.Call(hwnd, uintptr(msg), wParam, lParam)
	return ret
}

func (a *uiApp) selectedPoolID() string {
	idx, _, _ := procSendMessageW.Call(a.comboHwnd, cbGetCurSel, 0, 0)
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.pol == nil {
		return "pool1"
	}
	pools := a.pol.AllVpnPools()
	i := int(int32(idx))
	if i >= 0 && i < len(pools) {
		return pools[i].ID
	}
	if len(pools) > 0 {
		return pools[0].ID
	}
	return "pool1"
}

func (a *uiApp) reloadAndRefreshAsync() {
	go func() {
		pol, polErr := loadPolicyFile(a.policyPath)
		resp, ipcErr := ipc.SendControlCommand(ipc.ControlRequest{Cmd: "status"}, 1500*time.Millisecond)
		a.mu.Lock()
		if polErr == nil {
			a.pol = pol
		} else if a.lastMsg == "" {
			a.lastMsg = fmt.Sprintf("policy: %v", polErr)
		}
		if ipcErr != nil {
			resp = nil
		}
		txt := formatStatusReport(resp, a.pol, a.policyPath, a.lastMsg)
		if a.trayDiag != "" {
			txt += "\r\nТрей: " + a.trayDiag
		}
		a.mu.Unlock()

		setEditText(a.statusHwnd, txt)
		a.syncPoolCombo()
	}()
}

func (a *uiApp) renderCurrent() {
	a.reloadAndRefreshAsync()
}

func (a *uiApp) syncPoolCombo() {
	a.mu.Lock()
	pol := a.pol
	a.mu.Unlock()
	if pol == nil {
		return
	}
	cur := a.selectedPoolID()
	pools := pol.AllVpnPools()
	procSendMessageW.Call(a.comboHwnd, cbResetCont, 0, 0)
	selIdx := 0
	for i, p := range pools {
		p16, _ := windows.UTF16PtrFromString(p.ID)
		procSendMessageW.Call(a.comboHwnd, cbAddString, 0, uintptr(unsafe.Pointer(p16)))
		if strings.EqualFold(p.ID, cur) {
			selIdx = i
		}
	}
	procSendMessageW.Call(a.comboHwnd, cbSetCurSel, uintptr(selIdx), 0)
}

func (a *uiApp) setMsgAndRefresh(msg string) {
	a.mu.Lock()
	a.lastMsg = msg
	a.mu.Unlock()
	procPostMessageW.Call(a.hwnd, wmAppAsync, 0, 0)
}

func (a *uiApp) runPipeAction(cmd, poolID string) {
	go func() {
		resp, err := ipc.SendControlCommand(ipc.ControlRequest{Cmd: cmd, PoolID: poolID}, 15*time.Second)
		if err != nil {
			a.setMsgAndRefresh(fmt.Sprintf("%s(%s): %v", cmd, poolID, err))
			return
		}
		if !resp.OK {
			a.setMsgAndRefresh(fmt.Sprintf("%s(%s): %s", cmd, poolID, resp.Error))
			return
		}
		a.setMsgAndRefresh(fmt.Sprintf("%s(%s): OK", cmd, poolID))
	}()
}

func (a *uiApp) modifyPolicyAndSave(fn func(*core.PoolPolicy) (string, error)) {
	go func() {
		pol, err := loadPolicyFile(a.policyPath)
		if err != nil {
			a.setMsgAndRefresh(fmt.Sprintf("Ошибка чтения policy.json: %v", err))
			return
		}
		msg, err := fn(pol)
		if err != nil {
			a.setMsgAndRefresh(fmt.Sprintf("Ошибка изменения политики: %v", err))
			return
		}
		if err := savePolicyAtomic(a.policyPath, pol); err != nil {
			a.setMsgAndRefresh(fmt.Sprintf("Ошибка сохранения policy.json: %v", err))
			return
		}
		a.setMsgAndRefresh(msg)
	}()
}

func (a *uiApp) runServiceAction(args ...string) {
	go func() {
		cmd := exec.Command(a.serviceExe, args...)
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
		out, err := cmd.CombinedOutput()
		cleanOut := strings.TrimSpace(string(out))
		if len(cleanOut) > 160 {
			cleanOut = cleanOut[:160]
		}
		if err != nil {
			a.setMsgAndRefresh(fmt.Sprintf("CLI ошибка (%v): %s", err, cleanOut))
			return
		}
		a.setMsgAndRefresh("CLI OK: " + cleanOut)
	}()
}

func (a *uiApp) runSystemAction(exe string, args ...string) {
	go func() {
		cmd := exec.Command(exe, args...)
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
		out, err := cmd.CombinedOutput()
		if err != nil {
			a.setMsgAndRefresh(fmt.Sprintf("%s: %v (%s)", exe, err, strings.TrimSpace(string(out))))
			return
		}
		a.setMsgAndRefresh(fmt.Sprintf("%s %v: OK", exe, args))
	}()
}

func setEditText(hwnd uintptr, text string) {
	if hwnd == 0 {
		return
	}
	u16, err := windows.UTF16PtrFromString(text)
	if err == nil {
		procSetWindowTextW.Call(hwnd, uintptr(unsafe.Pointer(u16)))
	}
}

func encodeWin32Filter(pairs ...string) []uint16 {
	var out []uint16
	for _, p := range pairs {
		clean := strings.ReplaceAll(p, "\x00", "")
		out = append(out, utf16.Encode([]rune(clean))...)
		out = append(out, 0)
	}
	if len(out) == 0 {
		out = append(out, 0)
	}
	out = append(out, 0)
	return out
}

func pickExeDialog(owner uintptr, title string) string {
	buf := make([]uint16, 1024)
	filter := encodeWin32Filter("Programs (*.exe)", "*.exe", "All Files (*.*)", "*.*")
	title16, _ := windows.UTF16PtrFromString(title)
	ofn := openFileNameW{
		lStructSize: uint32(unsafe.Sizeof(openFileNameW{})),
		hwndOwner:   owner,
		lpstrFilter: &filter[0],
		lpstrFile:   &buf[0],
		nMaxFile:    uint32(len(buf)),
		lpstrTitle:  title16,
		flags:       0x00001800, // OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST
	}
	ok, _, _ := procGetOpenFileNameW.Call(uintptr(unsafe.Pointer(&ofn)))
	if ok == 0 {
		return ""
	}
	return windows.UTF16ToString(buf)
}

func confirmCleanUninstall(owner uintptr) bool {
	msg, _ := windows.UTF16PtrFromString("Удалить службу SNCNetworkController И полностью снять все WFP-барьеры (трафик Пула 1 пойдёт в обычный интернет)?")
	cap16, _ := windows.UTF16PtrFromString("Подтверждение удаления (D09)")
	rc, _, _ := procMessageBoxW.Call(owner, uintptr(unsafe.Pointer(msg)), uintptr(unsafe.Pointer(cap16)), mbYesNo|mbIconWarning)
	return rc == idYes
}

func allowTrayMessagesThroughUIPI(hwnd uintptr, taskbarCreated uint32) bool {
	if hwnd == 0 {
		return false
	}
	ok1, _, _ := procChangeWindowMessageFilterEx.Call(hwnd, wmAppTray, msgfltAllow, 0)
	if taskbarCreated != 0 {
		_, _, _ = procChangeWindowMessageFilterEx.Call(hwnd, uintptr(taskbarCreated), msgfltAllow, 0)
	}
	return ok1 != 0
}

func buildTrayBaseData(hwnd, hIcon uintptr) notifyIconDataW {
	var nid notifyIconDataW
	nid.cbSize = uint32(unsafe.Sizeof(nid))
	nid.hWnd = hwnd
	nid.uID = 1
	nid.uFlags = nifIcon | nifMsg | nifTip
	nid.uCallbackMessage = wmAppTray
	nid.hIcon = hIcon
	tip := windows.StringToUTF16("Secure Network Controller")
	copy(nid.szTip[:], tip)
	return nid
}

func buildTrayBalloonData(hwnd, hIcon uintptr, title, body string) notifyIconDataW {
	nid := buildTrayBaseData(hwnd, hIcon)
	nid.uFlags |= nifInfo
	nid.dwInfoFlags = niifInfo
	t16 := windows.StringToUTF16(title)
	copy(nid.szInfoTitle[:], t16)
	b16 := windows.StringToUTF16(body)
	copy(nid.szInfo[:], b16)
	return nid
}

func showTrayMinimizeBalloon(hwnd uintptr) {
	nid := buildTrayBalloonData(
		hwnd,
		app.hIcon,
		"Secure Network Controller",
		"Окно свёрнуто в трей (значок щита у часов или под стрелкой ^). Нажмите на значок или это уведомление, чтобы открыть.",
	)
	_, _, _ = procShellNotifyIconW.Call(nimModify, uintptr(unsafe.Pointer(&nid)))
}

func addTrayIcon(hwnd uintptr) bool {
	nid := buildTrayBaseData(hwnd, app.hIcon)
	ok, _, callErr := procShellNotifyIconW.Call(nimAdd, uintptr(unsafe.Pointer(&nid)))
	app.trayOn = (ok != 0)
	diag := fmt.Sprintf("NIM_ADD ok=%v cbSize=%d hIcon=%#x err=%v", app.trayOn, nid.cbSize, app.hIcon, callErr)
	app.mu.Lock()
	app.trayDiag = diag
	app.mu.Unlock()
	uiLog("addTrayIcon: hwnd=%#x %s", hwnd, diag)
	return app.trayOn
}

func ensureTrayIcon(hwnd uintptr) bool {
	nid := buildTrayBaseData(hwnd, app.hIcon)
	ok, _, callErr := procShellNotifyIconW.Call(nimModify, uintptr(unsafe.Pointer(&nid)))
	if ok != 0 {
		app.trayOn = true
		diag := fmt.Sprintf("NIM_MODIFY ok=true cbSize=%d hIcon=%#x", nid.cbSize, app.hIcon)
		app.mu.Lock()
		app.trayDiag = diag
		app.mu.Unlock()
		uiLog("ensureTrayIcon: hwnd=%#x %s", hwnd, diag)
		return true
	}
	uiLog("ensureTrayIcon: NIM_MODIFY failed (err=%v); retrying NIM_ADD", callErr)
	return addTrayIcon(hwnd)
}

func removeTrayIcon(hwnd uintptr) {
	if !app.trayOn {
		return
	}
	var nid notifyIconDataW
	nid.cbSize = uint32(unsafe.Sizeof(nid))
	nid.hWnd = hwnd
	nid.uID = 1
	procShellNotifyIconW.Call(nimDelete, uintptr(unsafe.Pointer(&nid)))
	app.trayOn = false
}
