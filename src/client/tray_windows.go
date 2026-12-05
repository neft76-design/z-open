//go:build windows

package main

import (
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	trayMsgCode        = 0x8001
	trayNimAdd         = 0x00000000
	trayNimModify      = 0x00000001
	trayNimDelete      = 0x00000002
	trayNifMsg         = 0x00000001
	trayNifIcon        = 0x00000002
	trayNifTip         = 0x00000004
	trayNifInfo        = 0x00000010
	trayNiifInfo       = 0x00000001
	trayWmLButtonUp    = 0x0202
	trayWmLButtonDbl   = 0x0203
	trayWmRButtonUp    = 0x0205
	trayNinSelect      = 0x0400
	trayNinBalloonClk  = 0x0405
	trayMsgfltAllow    = 1
	trayImageIcon      = 1
	trayLrDefaultSize  = 0x0040
	trayLrShared       = 0x8000
	trayWmSetIcon      = 0x0080
	trayIconSmall      = 0
	trayIconBig        = 1
	gwlpWndProc        = ^uintptr(3) // -4
)

var (
	u32Mod                        = windows.NewLazySystemDLL("user32.dll")
	shell32Mod                    = windows.NewLazySystemDLL("shell32.dll")
	k32TrayMod                    = windows.NewLazySystemDLL("kernel32.dll")
	procGetModuleHandleTray       = k32TrayMod.NewProc("GetModuleHandleW")
	procLoadImageW                = u32Mod.NewProc("LoadImageW")
	procLoadIconW                 = u32Mod.NewProc("LoadIconW")
	procSendMessageTrayW          = u32Mod.NewProc("SendMessageW")
	procFindWindowW               = u32Mod.NewProc("FindWindowW")
	procSetWindowLongPtrW         = u32Mod.NewProc("SetWindowLongPtrW")
	procCallWindowProcW           = u32Mod.NewProc("CallWindowProcW")
	procRegisterWindowMessageW    = u32Mod.NewProc("RegisterWindowMessageW")
	procChangeWindowMessageFilter = u32Mod.NewProc("ChangeWindowMessageFilterEx")
	procShowWindow                = u32Mod.NewProc("ShowWindow")
	procSetForegroundWindow       = u32Mod.NewProc("SetForegroundWindow")
	procShellNotifyIconW          = shell32Mod.NewProc("Shell_NotifyIconW")
)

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

type TrayManager struct {
	hwnd             uintptr
	hIcon            uintptr
	prevWndProc      uintptr
	wmTaskbarCreated uint32
	trayOn           bool
	onRestore        func()
}

var activeTray *TrayManager

func InitWindowTray(title string, onRestore func()) *TrayManager {
	tPtr, _ := windows.UTF16PtrFromString(title)
	hwnd, _, _ := procFindWindowW.Call(0, uintptr(unsafe.Pointer(tPtr)))
	if hwnd == 0 {
		return nil
	}
	hInst, _, _ := procGetModuleHandleTray.Call(0)
	hIconBig, _, _ := procLoadImageW.Call(hInst, 1, trayImageIcon, 32, 32, trayLrShared)
	hIconSmall, _, _ := procLoadImageW.Call(hInst, 1, trayImageIcon, 16, 16, trayLrShared)
	if hIconBig != 0 {
		_, _, _ = procSendMessageTrayW.Call(hwnd, trayWmSetIcon, trayIconBig, hIconBig)
	}
	if hIconSmall != 0 {
		_, _, _ = procSendMessageTrayW.Call(hwnd, trayWmSetIcon, trayIconSmall, hIconSmall)
	}
	hIcon := hIconSmall
	if hIcon == 0 {
		hIcon, _, _ = procLoadImageW.Call(hInst, 1, trayImageIcon, 0, 0, trayLrDefaultSize|trayLrShared)
	}
	if hIcon == 0 {
		hIcon, _, _ = procLoadImageW.Call(0, 32518, trayImageIcon, 0, 0, trayLrDefaultSize|trayLrShared)
	}
	if hIcon == 0 {
		hIcon, _, _ = procLoadIconW.Call(0, 32512)
	}
	tbPtr, _ := windows.UTF16PtrFromString("TaskbarCreated")
	tbMsg, _, _ := procRegisterWindowMessageW.Call(uintptr(unsafe.Pointer(tbPtr)))

	tm := &TrayManager{
		hwnd:             hwnd,
		hIcon:            hIcon,
		wmTaskbarCreated: uint32(tbMsg),
		onRestore:        onRestore,
	}
	activeTray = tm
	_, _, _ = procChangeWindowMessageFilter.Call(hwnd, trayMsgCode, trayMsgfltAllow, 0)
	if tm.wmTaskbarCreated != 0 {
		_, _, _ = procChangeWindowMessageFilter.Call(hwnd, uintptr(tm.wmTaskbarCreated), trayMsgfltAllow, 0)
	}
	cb := syscall.NewCallback(traySubclassWndProc)
	prev, _, _ := procSetWindowLongPtrW.Call(hwnd, gwlpWndProc, cb)
	tm.prevWndProc = prev
	tm.Add()
	return tm
}

func (t *TrayManager) Add() bool {
	if t == nil || t.hwnd == 0 {
		return false
	}
	nid := t.baseNID()
	ok, _, _ := procShellNotifyIconW.Call(trayNimAdd, uintptr(unsafe.Pointer(&nid)))
	t.trayOn = (ok != 0)
	return t.trayOn
}

func (t *TrayManager) Ensure() bool {
	if t == nil || t.hwnd == 0 {
		return false
	}
	nid := t.baseNID()
	ok, _, _ := procShellNotifyIconW.Call(trayNimModify, uintptr(unsafe.Pointer(&nid)))
	if ok != 0 {
		t.trayOn = true
		return true
	}
	return t.Add()
}

func (t *TrayManager) Remove() {
	if t == nil || !t.trayOn || t.hwnd == 0 {
		return
	}
	nid := t.baseNID()
	_, _, _ = procShellNotifyIconW.Call(trayNimDelete, uintptr(unsafe.Pointer(&nid)))
	t.trayOn = false
}

// BringToFront restores the hidden/minimized window and focuses it in the foreground.
func (t *TrayManager) BringToFront() {
	if t == nil || t.hwnd == 0 {
		return
	}
	const swRestore = 9
	_, _, _ = procShowWindow.Call(t.hwnd, swRestore)
	_, _, _ = procSetForegroundWindow.Call(t.hwnd)
}

func (t *TrayManager) baseNID() notifyIconDataW {
	var nid notifyIconDataW
	nid.cbSize = uint32(unsafe.Sizeof(nid))
	nid.hWnd = t.hwnd
	nid.uID = 1
	nid.uFlags = trayNifIcon | trayNifMsg | trayNifTip
	nid.uCallbackMessage = trayMsgCode
	nid.hIcon = t.hIcon
	copy(nid.szTip[:], windows.StringToUTF16("Z Open — Изолированный VPN и DPI-Direct"))
	return nid
}

func traySubclassWndProc(hwnd uintptr, msg uint32, wParam, lParam uintptr) uintptr {
	tm := activeTray
	if tm != nil {
		if tm.wmTaskbarCreated != 0 && msg == tm.wmTaskbarCreated {
			tm.Add()
		}
		if msg == trayMsgCode {
			code := uint32(lParam)
			if code == trayWmLButtonUp || code == trayWmLButtonDbl || code == trayWmRButtonUp || code == trayNinSelect || code == trayNinBalloonClk {
				if tm.onRestore != nil {
					tm.onRestore()
				}
				return 0
			}
		}
		ret, _, _ := procCallWindowProcW.Call(tm.prevWndProc, hwnd, uintptr(msg), wParam, lParam)
		return ret
	}
	return 0
}
