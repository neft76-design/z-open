//go:build windows

package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"strings"
	"syscall"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	wmDestroy    = 0x0002
	wmCommand    = 0x0111
	wmAppRefresh = 0x8002
	wmAppAlert   = 0x8003

	wsOverlappedWindow = 0x00CF0000
	wsVisible          = 0x10000000
	wsChild            = 0x40000000
	wsVScroll          = 0x00200000
	wsBorder           = 0x00800000
	wsTabStop          = 0x00010000

	esMultiline   = 0x0004
	esAutoVScroll = 0x0040
	esReadOnly    = 0x0800
	bsPushButton  = 0x00000000
	lbsNotify     = 0x0001
	lbnSelChange  = 1

	lbResetContent = 0x0184
	lbAddString    = 0x0180
	lbGetCurSel    = 0x0188
	lbSetCurSel    = 0x0186
	emSetSel       = 0x00B1
	emScrollCaret  = 0x00B7
	wmSetFont      = 0x0030

	mbOK            = 0x00000000
	mbOkCancel      = 0x00000001
	mbYesNo         = 0x00000004
	mbIconInfo      = 0x00000040
	mbIconWarning   = 0x00000030
	mbSetForeground = 0x00010000
	mbTopMost       = 0x00040000
	idOK            = 1
	idYes           = 6
)

const (
	idBtnKey1    = 101
	idBtnKey2    = 102
	idLblKey1    = 103
	idLblKey2    = 104
	idListSteps  = 105
	idLblDesc    = 106
	idEditLog    = 107
	idBtnRunOne  = 108
	idBtnRunAuto = 109
	idBtnExport  = 110
	idBtnCleanup = 111
)

var (
	gdi32    = windows.NewLazySystemDLL("gdi32.dll")
	comdlg32 = windows.NewLazySystemDLL("comdlg32.dll")

	procGetModuleHandleW = kernel32.NewProc("GetModuleHandleW")
	procLoadIconW        = user32.NewProc("LoadIconW")
	procLoadCursorW      = user32.NewProc("LoadCursorW")
	procRegisterClassExW = user32.NewProc("RegisterClassExW")
	procCreateWindowExW  = user32.NewProc("CreateWindowExW")
	procDefWindowProcW   = user32.NewProc("DefWindowProcW")
	procShowWindow       = user32.NewProc("ShowWindow")
	procUpdateWindow     = user32.NewProc("UpdateWindow")
	procGetMessageW      = user32.NewProc("GetMessageW")
	procTranslateMessage = user32.NewProc("TranslateMessage")
	procDispatchMessageW = user32.NewProc("DispatchMessageW")
	procPostQuitMessage  = user32.NewProc("PostQuitMessage")
	procPostMessageW     = user32.NewProc("PostMessageW")
	procSendMessageW     = user32.NewProc("SendMessageW")
	procSetWindowTextW   = user32.NewProc("SetWindowTextW")
	procMessageBoxW      = user32.NewProc("MessageBoxW")
	procCreateFontW      = gdi32.NewProc("CreateFontW")
	procGetSaveFileNameW = comdlg32.NewProc("GetSaveFileNameW")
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

type uiAlert struct {
	title string
	body  string
}

type standApp struct {
	hwnd     uintptr
	hInst    uintptr
	hFontUI  uintptr
	hFontLog uintptr
	lblKey1  uintptr
	lblKey2  uintptr
	listBox  uintptr
	lblDesc  uintptr
	editLog  uintptr

	runner  *StandRunner
	busy    atomic.Bool
	alertMu sync.Mutex
	alerts  []uiAlert
}

var ui standApp

func (a *standApp) Log(msg string)  { a.triggerRefresh() }
func (a *standApp) OnStepChanged()  { a.triggerRefresh() }
func (a *standApp) triggerRefresh() {
	if a.hwnd != 0 {
		procPostMessageW.Call(a.hwnd, wmAppRefresh, 0, 0)
	}
}

func (a *standApp) postAlert(title, body string) {
	a.alertMu.Lock()
	a.alerts = append(a.alerts, uiAlert{title: title, body: body})
	a.alertMu.Unlock()
	if a.hwnd != 0 {
		procPostMessageW.Call(a.hwnd, wmAppAlert, 0, 0)
	}
}

func (a *standApp) InfoPrompt(title, body string) bool {
	t16, _ := windows.UTF16PtrFromString(title)
	b16, _ := windows.UTF16PtrFromString(body)
	rc, _, _ := procMessageBoxW.Call(0, uintptr(unsafe.Pointer(b16)), uintptr(unsafe.Pointer(t16)), mbOkCancel|mbIconInfo|mbTopMost|mbSetForeground)
	return rc == idOK
}

func (a *standApp) YesNoPrompt(title, body string) bool {
	t16, _ := windows.UTF16PtrFromString(title)
	b16, _ := windows.UTF16PtrFromString(body)
	rc, _, _ := procMessageBoxW.Call(0, uintptr(unsafe.Pointer(b16)), uintptr(unsafe.Pointer(t16)), mbYesNo|mbIconInfo|mbTopMost|mbSetForeground)
	return rc == idYes
}

func main() {
	runtime.LockOSThread()
	elevatedSpawned, err := EnsureElevated()
	if err != nil {
		showErrorBox("SNC — Тестовый стенд", "Требуются права администратора: "+err.Error())
		return
	}
	if elevatedSpawned {
		return
	}

	exe, _ := os.Executable()
	standDir := filepath.Dir(exe)
	binDir := filepath.Join(standDir, "bin")
	logsDir := filepath.Join(standDir, "logs")

	jm, err := NewOrLoadJournal(logsDir, DefaultLabDir)
	if err != nil {
		showErrorBox("SNC — Ошибка журнала", err.Error())
		return
	}
	ui.runner = NewStandRunner(standDir, binDir, jm, &ui)
	jm.Log(fmt.Sprintf("Открыт стенд (сессия %s). Выберите тесты по шагам [0..10] или нажмите «Автопрогон (шаги 0–5)».", jm.State.SessionID))
	if fileMissing(filepath.Join(binDir, "snc-service.exe")) {
		jm.Log("ВНИМАНИЕ: папка bin\\ не найдена рядом с SNC-TestStand.exe — распакуйте весь ZIP-архив целиком перед запуском тестов.")
	}

	hInst, _, _ := procGetModuleHandleW.Call(0)
	ui.hInst = hInst
	hIcon, _, _ := procLoadIconW.Call(0, 32516)
	if hIcon == 0 {
		hIcon, _, _ = procLoadIconW.Call(0, 32512)
	}
	hCursor, _, _ := procLoadCursorW.Call(0, 32512)

	clsName, _ := windows.UTF16PtrFromString("SNCTestStandWindow")
	wndTitle, _ := windows.UTF16PtrFromString("SNC — Тестовый стенд (Windows 11)")
	wc := wndClassExW{
		cbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
		lpfnWndProc:   windows.NewCallback(wndProc),
		hInstance:     hInst,
		hIcon:         hIcon,
		hCursor:       hCursor,
		hbrBackground: 6,
		lpszClassName: clsName,
		hIconSm:       hIcon,
	}
	procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))

	hwnd, _, _ := procCreateWindowExW.Call(
		0, uintptr(unsafe.Pointer(clsName)), uintptr(unsafe.Pointer(wndTitle)),
		wsOverlappedWindow|wsVisible, 80, 60, 990, 650,
		0, 0, hInst, 0,
	)
	ui.hwnd = hwnd
	createControls(hwnd)
	refreshView()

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
	uiFontName, _ := windows.UTF16PtrFromString("Segoe UI")
	logFontName, _ := windows.UTF16PtrFromString("Consolas")
	ui.hFontUI, _, _ = procCreateFontW.Call(uintptr(^uint32(15)+1), 0, 0, 0, 400, 0, 0, 0, 1, 0, 0, 0, 0, uintptr(unsafe.Pointer(uiFontName)))
	ui.hFontLog, _, _ = procCreateFontW.Call(uintptr(^uint32(14)+1), 0, 0, 0, 400, 0, 0, 0, 1, 0, 0, 0, 0, uintptr(unsafe.Pointer(logFontName)))

	makeCtrl := func(cls string, text string, style uint32, x, y, w, h int, id uintptr, font uintptr) uintptr {
		c16, _ := windows.UTF16PtrFromString(cls)
		t16, _ := windows.UTF16PtrFromString(text)
		ctrl, _, _ := procCreateWindowExW.Call(0, uintptr(unsafe.Pointer(c16)), uintptr(unsafe.Pointer(t16)),
			uintptr(style), uintptr(x), uintptr(y), uintptr(w), uintptr(h), hwnd, id, ui.hInst, 0)
		procSendMessageW.Call(ctrl, wmSetFont, font, 1)
		return ctrl
	}

	makeCtrl("BUTTON", "1. Вставить VPN-ключ из буфера", wsChild|wsVisible|wsTabStop|bsPushButton, 14, 12, 235, 30, idBtnKey1, ui.hFontUI)
	ui.lblKey1 = makeCtrl("STATIC", "Ключ 1: не задан", wsChild|wsVisible, 258, 18, 225, 22, idLblKey1, ui.hFontUI)
	makeCtrl("BUTTON", "2. Второй VPN-ключ (опц.)", wsChild|wsVisible|wsTabStop|bsPushButton, 495, 12, 220, 30, idBtnKey2, ui.hFontUI)
	ui.lblKey2 = makeCtrl("STATIC", "Ключ 2: не задан", wsChild|wsVisible, 724, 18, 240, 22, idLblKey2, ui.hFontUI)

	ui.listBox = makeCtrl("LISTBOX", "", wsChild|wsVisible|wsBorder|wsVScroll|wsTabStop|lbsNotify, 14, 52, 435, 380, idListSteps, ui.hFontUI)

	makeCtrl("BUTTON", "Выполнить выбранный тест", wsChild|wsVisible|wsTabStop|bsPushButton, 14, 442, 435, 36, idBtnRunOne, ui.hFontUI)
	makeCtrl("BUTTON", "Автопрогон (шаги 0–5)", wsChild|wsVisible|wsTabStop|bsPushButton, 14, 484, 435, 36, idBtnRunAuto, ui.hFontUI)
	makeCtrl("BUTTON", "Выгрузить общий журнал (ZIP)...", wsChild|wsVisible|wsTabStop|bsPushButton, 14, 526, 435, 36, idBtnExport, ui.hFontUI)
	makeCtrl("BUTTON", "Аварийный сброс (вернуть сеть)", wsChild|wsVisible|wsTabStop|bsPushButton, 14, 568, 435, 32, idBtnCleanup, ui.hFontUI)

	ui.lblDesc = makeCtrl("STATIC", "", wsChild|wsVisible|wsBorder, 462, 52, 502, 64, idLblDesc, ui.hFontUI)
	ui.editLog = makeCtrl("EDIT", "", wsChild|wsVisible|wsBorder|wsVScroll|esMultiline|esAutoVScroll|esReadOnly, 462, 124, 502, 476, idEditLog, ui.hFontLog)
}

func wndProc(hwnd uintptr, msg uint32, wParam, lParam uintptr) uintptr {
	defer func() {
		if r := recover(); r != nil {
			msgTxt := fmt.Sprintf("Внутренняя ошибка интерфейса: %v", r)
			if ui.runner != nil && ui.runner.Journal != nil {
				ui.runner.Journal.Log("КРИТИЧЕСКАЯ ОШИБКА UI: " + msgTxt)
			}
			t16, _ := windows.UTF16PtrFromString("SNC — Внутренняя ошибка")
			b16, _ := windows.UTF16PtrFromString(msgTxt)
			procMessageBoxW.Call(0, uintptr(unsafe.Pointer(b16)), uintptr(unsafe.Pointer(t16)), mbOK|mbIconWarning|mbTopMost|mbSetForeground)
		}
	}()
	switch msg {
	case wmAppRefresh:
		refreshView()
		return 0
	case wmAppAlert:
		ui.alertMu.Lock()
		pending := append([]uiAlert(nil), ui.alerts...)
		ui.alerts = nil
		ui.alertMu.Unlock()
		for _, al := range pending {
			showErrorBox(al.title, al.body)
		}
		return 0
	case wmCommand:
		id := uint16(wParam & 0xFFFF)
		code := uint16((wParam >> 16) & 0xFFFF)
		if id == idListSteps && code == lbnSelChange {
			updateStepDesc()
			return 0
		}
		switch id {
		case idBtnKey1:
			handleIntakeKey(1)
		case idBtnKey2:
			handleIntakeKey(2)
		case idBtnRunOne:
			handleRunStep(selectedStep())
		case idBtnRunAuto:
			handleRunAuto()
		case idBtnExport:
			handleExportZip()
		case idBtnCleanup:
			handleEmergencyCleanup()
		}
		return 0
	case wmDestroy:
		_ = ui.runner.Journal.Save()
		procPostQuitMessage.Call(0)
		return 0
	}
	ret, _, _ := procDefWindowProcW.Call(hwnd, uintptr(msg), wParam, lParam)
	return ret
}

func selectedStep() int {
	idx, _, _ := procSendMessageW.Call(ui.listBox, lbGetCurSel, 0, 0)
	s := int(int32(idx))
	if s < 0 || s >= TotalSteps {
		return 0
	}
	return s
}

func refreshView() {
	if ui.listBox == 0 || ui.runner == nil {
		return
	}
	cur := selectedStep()
	steps, logTxt, st := ui.runner.Journal.SnapshotSteps()

	procSendMessageW.Call(ui.listBox, lbResetContent, 0, 0)
	for _, sd := range StepDefs {
		badge := "[  ]"
		if meta, ok := steps[sd.ID]; ok {
			switch meta.Status {
			case "running":
				badge = "[>>]"
			case "pass":
				badge = "[OK]"
			case "fail":
				badge = "[!!]"
			case "skip":
				badge = "[--]"
			}
		}
		line := fmt.Sprintf("%s %s", badge, sd.Title)
		l16, _ := windows.UTF16PtrFromString(line)
		procSendMessageW.Call(ui.listBox, lbAddString, 0, uintptr(unsafe.Pointer(l16)))
	}
	procSendMessageW.Call(ui.listBox, lbSetCurSel, uintptr(cur), 0)

	k1 := "Ключ 1: не задан"
	if st.Key1Redacted != "" {
		k1 = "Ключ 1: запечатан (" + st.Key1Redacted + ")"
	}
	k2 := "Ключ 2: не задан"
	if st.Key2Redacted != "" {
		k2 = "Ключ 2: запечатан (" + st.Key2Redacted + ")"
	}
	setText(ui.lblKey1, k1)
	setText(ui.lblKey2, k2)
	setText(ui.editLog, logTxt)
	procSendMessageW.Call(ui.editLog, emSetSel, uintptr(len(logTxt)), uintptr(len(logTxt)))
	procSendMessageW.Call(ui.editLog, emScrollCaret, 0, 0)
	updateStepDesc()
}

func updateStepDesc() {
	idx := selectedStep()
	sd := StepDefs[idx]
	steps, _, _ := ui.runner.Journal.SnapshotSteps()
	txt := sd.Description
	if m, ok := steps[idx]; ok && m.Summary != "" {
		txt += "\r\nИтог: " + m.Summary
	}
	setText(ui.lblDesc, txt)
}

func handleIntakeKey(slot int) {
	if !ui.busy.CompareAndSwap(false, true) {
		showErrorBox("Занято", "Дождитесь завершения текущего теста.")
		return
	}
	rawURI, err := ReadAndClearClipboardText(ui.hwnd)
	if err != nil {
		ui.busy.Store(false)
		showErrorBox("Ошибка VPN-ключа", err.Error())
		return
	}
	ui.runner.Journal.Log(fmt.Sprintf("Ключ %d прочитан из буфера (буфер очищен). Запечатывание в DPAPI...", slot))
	refreshView()
	go func() {
		defer ui.busy.Store(false)
		defer ui.triggerRefresh()
		if _, err := ui.runner.ProcessAndSealKey(slot, rawURI); err != nil {
			msg := SanitizeText(err.Error(), ui.runner.Journal.State.SensitiveIPs)
			ui.runner.Journal.Log("Ошибка запечатывания ключа: " + msg)
			ui.postAlert("Ошибка VPN-ключа", msg)
		}
	}()
}

func handleRunStep(stepIdx int) {
	if !ui.busy.CompareAndSwap(false, true) {
		showErrorBox("Занято", "Другой тест уже выполняется.")
		return
	}
	go func() {
		defer ui.busy.Store(false)
		ui.runner.RunStep(stepIdx)
	}()
}

func handleRunAuto() {
	if !ui.busy.CompareAndSwap(false, true) {
		showErrorBox("Занято", "Другой тест уже выполняется.")
		return
	}
	go func() {
		defer ui.busy.Store(false)
		for i := 0; i <= 5; i++ {
			ui.runner.RunStep(i)
			steps, _, _ := ui.runner.Journal.SnapshotSteps()
			if steps[i].Status == "fail" {
				ui.runner.Journal.Log(fmt.Sprintf("Автопрогон остановлен на шаге %d из-за ошибки.", i))
				ui.triggerRefresh()
				break
			}
		}
	}()
}

func handleExportZip() {
	defaultName := fmt.Sprintf("SNC-Physical-Report-%s.zip", ui.runner.Journal.State.SessionID)
	dest := pickSaveZipDialog(ui.hwnd, defaultName, filepath.Join(ui.runner.StandDir, "logs"))
	if dest == "" {
		return
	}
	if err := ui.runner.Journal.ExportReportZip(dest); err != nil {
		showErrorBox("Ошибка экспорта", err.Error())
		return
	}
	ui.runner.Journal.Log("Общий журнал сохранён в ZIP: " + dest)
	refreshView()
	msg := fmt.Sprintf("Готово! Журнал (без секретов и паролей) сохранён:\n\n%s\n\nОтправьте этот ZIP-файл агенту.", dest)
	t16, _ := windows.UTF16PtrFromString("Выгрузка завершена")
	b16, _ := windows.UTF16PtrFromString(msg)
	procMessageBoxW.Call(ui.hwnd, uintptr(unsafe.Pointer(b16)), uintptr(unsafe.Pointer(t16)), mbOK|mbIconInfo)
	cmd := exec.Command("explorer.exe", "/select,"+dest)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	_ = cmd.Start()
}

func handleEmergencyCleanup() {
	if ui.busy.Load() {
		showErrorBox("Занято", "Дождитесь завершения текущего теста.")
		return
	}
	t16, _ := windows.UTF16PtrFromString("Аварийный сброс")
	b16, _ := windows.UTF16PtrFromString("Остановить и удалить службу SNCNetworkController и снять все WFP-барьеры, чтобы вернуть обычный интернет?")
	rc, _, _ := procMessageBoxW.Call(ui.hwnd, uintptr(unsafe.Pointer(b16)), uintptr(unsafe.Pointer(t16)), mbYesNo|mbIconWarning)
	if rc != idYes {
		return
	}
	if !ui.busy.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer ui.busy.Store(false)
		_ = ui.runner.RunEmergencyCleanup()
		ui.triggerRefresh()
	}()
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

func pickSaveZipDialog(owner uintptr, defaultFile, initialDir string) string {
	buf := make([]uint16, 1024)
	copy(buf, windows.StringToUTF16(defaultFile))
	filter := encodeWin32Filter("ZIP Archives (*.zip)", "*.zip", "All Files (*.*)", "*.*")
	title16, _ := windows.UTF16PtrFromString("Сохранить общий журнал для агента")
	dir16, _ := windows.UTF16PtrFromString(initialDir)
	defExt, _ := windows.UTF16PtrFromString("zip")
	ofn := openFileNameW{
		lStructSize:     uint32(unsafe.Sizeof(openFileNameW{})),
		hwndOwner:       owner,
		lpstrFilter:     &filter[0],
		lpstrFile:       &buf[0],
		nMaxFile:        uint32(len(buf)),
		lpstrInitialDir: dir16,
		lpstrTitle:      title16,
		lpstrDefExt:     defExt,
		flags:           0x00000002 | 0x00000800, // OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST
	}
	ok, _, _ := procGetSaveFileNameW.Call(uintptr(unsafe.Pointer(&ofn)))
	if ok == 0 {
		return ""
	}
	return windows.UTF16ToString(buf)
}

func setText(hwnd uintptr, s string) {
	if hwnd == 0 {
		return
	}
	u16, err := windows.UTF16PtrFromString(s)
	if err == nil {
		procSetWindowTextW.Call(hwnd, uintptr(unsafe.Pointer(u16)))
	}
}

func showErrorBox(title, body string) {
	t16, _ := windows.UTF16PtrFromString(title)
	b16, _ := windows.UTF16PtrFromString(body)
	procMessageBoxW.Call(ui.hwnd, uintptr(unsafe.Pointer(b16)), uintptr(unsafe.Pointer(t16)), mbOK|mbIconWarning)
}
