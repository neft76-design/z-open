//go:build windows

package main

import (
	_ "embed"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

//go:embed payload/snc-client.zip
var embeddedPayload []byte

const (
	wsOverlappedWindow = 0x00CF0000
	wsCaption          = 0x00C00000
	wsSysMenu          = 0x00080000
	wsMinimizeBox      = 0x00020000
	wsVisible          = 0x10000000
	wsChild            = 0x40000000
	wsBorder           = 0x00800000
	wsTabStop          = 0x00010000
	wsExClientEdge     = 0x00000200

	esAutoHScroll    = 0x0080
	bsPushButton     = 0x00000000
	bsDefPushButton  = 0x00000001
	bsAutoCheckBox   = 0x00000003
	bmGetCheck       = 0x00F0
	bmSetCheck       = 0x00F1
	bstChecked       = 0x0001
	pbmSetPos        = 0x0402
	wmCreate         = 0x0001
	wmDestroy        = 0x0002
	wmCommand        = 0x0111
	wmSetFont        = 0x0030
	wmAppProgress    = 0x8001
	wmAppDone        = 0x8002
	swShow           = 5
	mbIconError      = 0x00000010
	mbIconInfo       = 0x00000040
	colorBtnFace     = 15
	smCxScreen       = 0
	smCyScreen       = 1
	defaultGUIFont   = 17
)

const (
	idEditDir      = 101
	idChkDesktop   = 102
	idChkLaunch    = 103
	idChkRemoveDat = 104
	idLblStatus    = 105
	idProgress     = 106
	idBtnAction    = 201
	idBtnClose     = 202
)

var (
	user32   = windows.NewLazySystemDLL("user32.dll")
	gdi32    = windows.NewLazySystemDLL("gdi32.dll")
	comctl32 = windows.NewLazySystemDLL("comctl32.dll")
	shell32  = windows.NewLazySystemDLL("shell32.dll")
	kernel32 = windows.NewLazySystemDLL("kernel32.dll")

	procGetModuleHandleW    = kernel32.NewProc("GetModuleHandleW")
	procInitCommonControls  = comctl32.NewProc("InitCommonControlsEx")
	procLoadImageW          = user32.NewProc("LoadImageW")
	procLoadIconW           = user32.NewProc("LoadIconW")
	procLoadCursorW         = user32.NewProc("LoadCursorW")
	procRegisterClassExW    = user32.NewProc("RegisterClassExW")
	procCreateWindowExW     = user32.NewProc("CreateWindowExW")
	procDefWindowProcW      = user32.NewProc("DefWindowProcW")
	procShowWindow          = user32.NewProc("ShowWindow")
	procUpdateWindow        = user32.NewProc("UpdateWindow")
	procGetMessageW         = user32.NewProc("GetMessageW")
	procTranslateMessage    = user32.NewProc("TranslateMessage")
	procDispatchMessageW    = user32.NewProc("DispatchMessageW")
	procPostQuitMessage     = user32.NewProc("PostQuitMessage")
	procPostMessageW        = user32.NewProc("PostMessageW")
	procSendMessageW        = user32.NewProc("SendMessageW")
	procSetWindowTextW      = user32.NewProc("SetWindowTextW")
	procGetWindowTextW      = user32.NewProc("GetWindowTextW")
	procEnableWindow        = user32.NewProc("EnableWindow")
	procMessageBoxW         = user32.NewProc("MessageBoxW")
	procGetSystemMetrics    = user32.NewProc("GetSystemMetrics")
	procGetStockObject      = gdi32.NewProc("GetStockObject")
	procCreateFontW         = gdi32.NewProc("CreateFontW")
	procShellExecuteW       = shell32.NewProc("ShellExecuteW")
)

type initCommonControlsEx struct {
	dwSize uint32
	dwICC  uint32
}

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

type msgStruct struct {
	hwnd     uintptr
	message  uint32
	wParam   uintptr
	lParam   uintptr
	time     uint32
	ptX      int32
	ptY      int32
	lPrivate uint32
}

type installerUI struct {
	uninstallMode bool
	installDir    string

	hwnd       uintptr
	hInst      uintptr
	hFont      uintptr
	hBoldFont  uintptr
	editDir    uintptr
	chkDesktop uintptr
	chkLaunch  uintptr
	chkRemData uintptr
	lblStatus  uintptr
	progress   uintptr
	btnAction  uintptr
	btnClose   uintptr

	mu         sync.Mutex
	statusText string
	pct        int
	errText    string
	running    bool
	finished   bool
}

var globalUI *installerUI

func main() {
	runtime.LockOSThread()

	uninstallFlag := flag.Bool("uninstall", false, "uninstall SNC Nexus cleanly")
	silentFlag := flag.Bool("silent", false, "run without interactive GUI")
	dirFlag := flag.String("dir", defaultInstallDir, "target installation directory")
	noDesktopFlag := flag.Bool("no-desktop", false, "skip desktop shortcut")
	noLaunchFlag := flag.Bool("no-launch", false, "do not launch client after install")
	removeDataFlag := flag.Bool("remove-data", false, "remove C:\\ProgramData\\SNC-Client during uninstall")
	flag.Parse()

	isUninstall := *uninstallFlag
	if !isUninstall {
		if self, err := os.Executable(); err == nil && strings.EqualFold(filepath.Base(self), uninstallerExeName) {
			isUninstall = true
		}
	}

	if !windows.GetCurrentProcessToken().IsElevated() {
		relaunchSelfElevated()
		return
	}

	if *silentFlag {
		var err error
		if isUninstall {
			err = Uninstall(UninstallOptions{
				InstallDir:     *dirFlag,
				RemoveUserData: *removeDataFlag,
			}, nil)
		} else {
			err = Install(embeddedPayload, InstallOptions{
				InstallDir:      *dirFlag,
				DesktopShortcut: !*noDesktopFlag,
				LaunchAfter:     !*noLaunchFlag,
			}, nil)
		}
		if err != nil {
			os.Exit(1)
		}
		return
	}

	ui := &installerUI{
		uninstallMode: isUninstall,
		installDir:    *dirFlag,
	}
	globalUI = ui
	os.Exit(ui.run())
}

func relaunchSelfElevated() {
	exe, err := os.Executable()
	if err != nil {
		return
	}
	var args []string
	for _, a := range os.Args[1:] {
		if strings.ContainsAny(a, " \t\"") {
			args = append(args, `"`+strings.ReplaceAll(a, `"`, `\"`)+`"`)
		} else {
			args = append(args, a)
		}
	}
	verb, _ := windows.UTF16PtrFromString("runas")
	filePtr, _ := windows.UTF16PtrFromString(exe)
	paramPtr, _ := windows.UTF16PtrFromString(strings.Join(args, " "))
	dirPtr, _ := windows.UTF16PtrFromString(filepath.Dir(exe))
	r1, _, _ := procShellExecuteW.Call(0, uintptr(unsafe.Pointer(verb)), uintptr(unsafe.Pointer(filePtr)), uintptr(unsafe.Pointer(paramPtr)), uintptr(unsafe.Pointer(dirPtr)), swShow)
	if r1 <= 32 {
		showMsgBox(0, "Установщик SNC Nexus", "Для установки и настройки службы Windows требуются права Администратора.", mbIconError)
	}
}

func (u *installerUI) run() int {
	icc := initCommonControlsEx{dwSize: uint32(unsafe.Sizeof(initCommonControlsEx{})), dwICC: 0x00000020}
	_, _, _ = procInitCommonControls.Call(uintptr(unsafe.Pointer(&icc)))

	hInst, _, _ := procGetModuleHandleW.Call(0)
	u.hInst = hInst
	u.hFont = createFont(16, 400)
	u.hBoldFont = createFont(20, 700)

	hIcon, _, _ := procLoadImageW.Call(hInst, 1, 1, 32, 32, 0)
	hIconSm, _, _ := procLoadImageW.Call(hInst, 1, 1, 16, 16, 0)
	if hIcon == 0 {
		hIcon, _, _ = procLoadIconW.Call(0, 32518) // IDI_SHIELD fallback
	}
	if hIcon == 0 {
		hIcon, _, _ = procLoadIconW.Call(0, 32512)
	}
	if hIconSm == 0 {
		hIconSm = hIcon
	}
	hCursor, _, _ := procLoadCursorW.Call(0, 32512)

	clsName, _ := windows.UTF16PtrFromString("SNCNexusSetupWnd")
	title := "Установка SNC Nexus — Изолированный VPN-клиент"
	if u.uninstallMode {
		title = "Удаление SNC Nexus"
	}
	titlePtr, _ := windows.UTF16PtrFromString(title)

	wc := wndClassExW{
		cbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
		lpfnWndProc:   syscall.NewCallback(setupWndProc),
		hInstance:     hInst,
		hIcon:         hIcon,
		hIconSm:       hIconSm,
		hCursor:       hCursor,
		hbrBackground: colorBtnFace + 1,
		lpszClassName: clsName,
	}
	_, _, _ = procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))

	const winW, winH = 560, 365
	scrW, _, _ := procGetSystemMetrics.Call(smCxScreen)
	scrH, _, _ := procGetSystemMetrics.Call(smCyScreen)
	posX := uintptr(220)
	posY := uintptr(160)
	if int(scrW) > winW {
		posX = uintptr((int(scrW) - winW) / 2)
	}
	if int(scrH) > winH {
		posY = uintptr((int(scrH) - winH) / 2)
	}

	style := uintptr(wsCaption | wsSysMenu | wsMinimizeBox | wsVisible)
	hwnd, _, err := procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(clsName)),
		uintptr(unsafe.Pointer(titlePtr)),
		style,
		posX, posY, winW, winH,
		0, 0, hInst, 0,
	)
	if hwnd == 0 {
		showMsgBox(0, title, fmt.Sprintf("Не удалось создать окно установщика: %v", err), mbIconError)
		return 1
	}
	u.hwnd = hwnd
	_, _, _ = procShowWindow.Call(hwnd, swShow)
	_, _, _ = procUpdateWindow.Call(hwnd)

	var m msgStruct
	for {
		ret, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(ret) <= 0 {
			break
		}
		_, _, _ = procTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
		_, _, _ = procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
	}
	return int(m.wParam)
}

func setupWndProc(hwnd, msg, wParam, lParam uintptr) uintptr {
	u := globalUI
	switch msg {
	case wmCreate:
		u.createControls(hwnd)
		return 0
	case wmCommand:
		id := uint16(wParam & 0xFFFF)
		switch id {
		case idBtnAction:
			u.startAction()
		case idBtnClose:
			_, _, _ = procPostQuitMessage.Call(0)
		}
		return 0
	case wmAppProgress:
		u.mu.Lock()
		txt := u.statusText
		pct := u.pct
		u.mu.Unlock()
		setWndText(u.lblStatus, txt)
		_, _, _ = procSendMessageW.Call(u.progress, pbmSetPos, uintptr(pct), 0)
		return 0
	case wmAppDone:
		u.mu.Lock()
		txt := u.statusText
		pct := u.pct
		errTxt := u.errText
		u.running = false
		u.finished = errTxt == ""
		u.mu.Unlock()
		_, _, _ = procSendMessageW.Call(u.progress, pbmSetPos, uintptr(pct), 0)
		_, _, _ = procEnableWindow.Call(u.btnClose, 1)
		if errTxt != "" {
			setWndText(u.lblStatus, "Ошибка: "+errTxt)
			_, _, _ = procEnableWindow.Call(u.btnAction, 1)
			showMsgBox(hwnd, "SNC Nexus Setup", errTxt, mbIconError)
		} else {
			setWndText(u.lblStatus, txt)
			setWndText(u.btnClose, "Готово")
			showMsgBox(hwnd, "SNC Nexus Setup", txt, mbIconInfo)
			_, _, _ = procPostQuitMessage.Call(0)
		}
		return 0
	case wmDestroy:
		_, _, _ = procPostQuitMessage.Call(0)
		return 0
	}
	r, _, _ := procDefWindowProcW.Call(hwnd, msg, wParam, lParam)
	return r
}

func (u *installerUI) createControls(hwnd uintptr) {
	u.hwnd = hwnd
	if u.uninstallMode {
		hTitle := u.addCtrl(0, "STATIC", "Удаление SNC Nexus и очистка сетевых фильтров", 24, 18, 500, 26, 0, 0)
		_, _, _ = procSendMessageW.Call(hTitle, wmSetFont, u.hBoldFont, 1)
		u.addCtrl(0, "STATIC", "Служба SNCNetworkController и все WFP-барьеры SNC будут полностью удалены.\nШтатные сетевые драйверы и маршруты Windows останутся в обычном режиме.", 24, 52, 500, 40, 0, 0)

		u.chkRemData = u.addCtrl(0, "BUTTON", "Удалить также сохранённые профили и логи (C:\\ProgramData\\SNC-Client)", 24, 108, 500, 24, bsAutoCheckBox|wsTabStop, idChkRemoveDat)
		u.progress = u.addCtrl(0, "msctls_progress32", "", 24, 154, 496, 20, 0, idProgress)
		u.lblStatus = u.addCtrl(0, "STATIC", "Нажмите «Удалить», чтобы полностью деактивировать и удалить клиент.", 24, 186, 496, 36, 0, idLblStatus)
		u.btnAction = u.addCtrl(0, "BUTTON", "Удалить SNC Nexus", 268, 270, 142, 32, bsDefPushButton|wsTabStop, idBtnAction)
		u.btnClose = u.addCtrl(0, "BUTTON", "Отмена", 420, 270, 100, 32, bsPushButton|wsTabStop, idBtnClose)
		return
	}

	hTitle := u.addCtrl(0, "STATIC", "SNC Nexus — Установка клиента изолированных VPN-пулов", 24, 18, 500, 26, 0, 0)
	_, _, _ = procSendMessageW.Call(hTitle, wmSetFont, u.hBoldFont, 1)
	u.addCtrl(0, "STATIC", "Двухдвижковый VPN-клиент (Xray + sing-box): системный режим при загрузке ОС, Белый список РФ и Split-DNS.\nПосле установки слоты пулов пусты; служба не активируется до создания первого пула.", 24, 48, 500, 42, 0, 0)

	u.addCtrl(0, "STATIC", "Папка установки:", 24, 100, 160, 20, 0, 0)
	u.editDir = u.addCtrl(wsExClientEdge, "EDIT", u.installDir, 24, 122, 496, 24, esAutoHScroll|wsTabStop, idEditDir)
	u.chkDesktop = u.addCtrl(0, "BUTTON", "Создать ярлык на Рабочем столе", 24, 156, 280, 22, bsAutoCheckBox|wsTabStop, idChkDesktop)
	_, _, _ = procSendMessageW.Call(u.chkDesktop, bmSetCheck, bstChecked, 0)
	u.chkLaunch = u.addCtrl(0, "BUTTON", "Запустить SNC Nexus после установки (настроить пул)", 24, 182, 460, 22, bsAutoCheckBox|wsTabStop, idChkLaunch)
	_, _, _ = procSendMessageW.Call(u.chkLaunch, bmSetCheck, bstChecked, 0)

	u.progress = u.addCtrl(0, "msctls_progress32", "", 24, 214, 496, 18, 0, idProgress)
	u.lblStatus = u.addCtrl(0, "STATIC", "Готово к установке. Нажмите «Установить».", 24, 240, 496, 22, 0, idLblStatus)
	u.btnAction = u.addCtrl(0, "BUTTON", "Установить", 300, 272, 110, 32, bsDefPushButton|wsTabStop, idBtnAction)
	u.btnClose = u.addCtrl(0, "BUTTON", "Отмена", 420, 272, 100, 32, bsPushButton|wsTabStop, idBtnClose)
}

func (u *installerUI) addCtrl(exStyle uint32, class, text string, x, y, w, h int, extraStyle uint32, id uint16) uintptr {
	clsPtr, _ := windows.UTF16PtrFromString(class)
	txtPtr, _ := windows.UTF16PtrFromString(text)
	style := uintptr(wsChild | wsVisible | extraStyle)
	hw, _, _ := procCreateWindowExW.Call(
		uintptr(exStyle),
		uintptr(unsafe.Pointer(clsPtr)),
		uintptr(unsafe.Pointer(txtPtr)),
		style,
		uintptr(x), uintptr(y), uintptr(w), uintptr(h),
		u.hwnd, uintptr(id), u.hInst, 0,
	)
	if hw != 0 && u.hFont != 0 {
		_, _, _ = procSendMessageW.Call(hw, wmSetFont, u.hFont, 1)
	}
	return hw
}

func (u *installerUI) startAction() {
	u.mu.Lock()
	if u.running {
		u.mu.Unlock()
		return
	}
	u.running = true
	u.errText = ""
	u.mu.Unlock()

	_, _, _ = procEnableWindow.Call(u.btnAction, 0)
	_, _, _ = procEnableWindow.Call(u.btnClose, 0)

	report := func(step string, pct int) {
		u.mu.Lock()
		u.statusText = step
		u.pct = pct
		u.mu.Unlock()
		_, _, _ = procPostMessageW.Call(u.hwnd, wmAppProgress, 0, 0)
	}

	if u.uninstallMode {
		remData := isChecked(u.chkRemData)
		go func() {
			err := Uninstall(UninstallOptions{
				InstallDir:     u.installDir,
				RemoveUserData: remData,
			}, report)
			u.finishAction("SNC Nexus успешно удалён. Сетевой стек Windows в штатном режиме.", err)
		}()
		return
	}

	dir := getWndText(u.editDir)
	withDesktop := isChecked(u.chkDesktop)
	launchAfter := isChecked(u.chkLaunch)
	go func() {
		err := Install(embeddedPayload, InstallOptions{
			InstallDir:      dir,
			DesktopShortcut: withDesktop,
			LaunchAfter:     launchAfter,
		}, report)
		u.finishAction("Установка SNC Nexus завершена.\nСлужбы деактивированы до настройки первого пула в мастере запуска.", err)
	}()
}

func (u *installerUI) finishAction(doneMsg string, err error) {
	u.mu.Lock()
	if err != nil {
		u.errText = err.Error()
		u.pct = 0
	} else {
		u.statusText = doneMsg
		u.pct = 100
	}
	u.mu.Unlock()
	_, _, _ = procPostMessageW.Call(u.hwnd, wmAppDone, 0, 0)
}

func createFont(height, weight int32) uintptr {
	face, _ := windows.UTF16PtrFromString("Segoe UI")
	negH := -height
	h, _, _ := procCreateFontW.Call(
		uintptr(negH), 0, 0, 0, uintptr(weight),
		0, 0, 0, 1, 0, 0, 5, 0,
		uintptr(unsafe.Pointer(face)),
	)
	if h == 0 {
		h, _, _ = procGetStockObject.Call(defaultGUIFont)
	}
	return h
}

func setWndText(hwnd uintptr, s string) {
	p, _ := windows.UTF16PtrFromString(s)
	_, _, _ = procSetWindowTextW.Call(hwnd, uintptr(unsafe.Pointer(p)))
}

func getWndText(hwnd uintptr) string {
	buf := make([]uint16, 1024)
	n, _, _ := procGetWindowTextW.Call(hwnd, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if n == 0 {
		return ""
	}
	return windows.UTF16ToString(buf[:n])
}

func isChecked(hwnd uintptr) bool {
	if hwnd == 0 {
		return false
	}
	r, _, _ := procSendMessageW.Call(hwnd, bmGetCheck, 0, 0)
	return r == bstChecked
}

func showMsgBox(hwnd uintptr, title, text string, flags uintptr) {
	tp, _ := windows.UTF16PtrFromString(title)
	mp, _ := windows.UTF16PtrFromString(text)
	_, _, _ = procMessageBoxW.Call(hwnd, uintptr(unsafe.Pointer(mp)), uintptr(unsafe.Pointer(tp)), flags)
}
