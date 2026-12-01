//go:build windows

package main

import (
	"archive/zip"
	"bytes"
	_ "embed"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestValidateInstallDirAndExtractPayload(t *testing.T) {
	if _, err := validateInstallDir(""); err == nil {
		t.Fatal("expected error for empty install dir")
	}
	if _, err := validateInstallDir(`C:\Windows\System32\snc`); err == nil {
		t.Fatal("expected error installing into Windows directory")
	}
	validDir, err := validateInstallDir(`C:\Program Files\SNC Nexus`)
	if err != nil || validDir != `C:\Program Files\SNC Nexus` {
		t.Fatalf("unexpected valid dir result: %q err=%v", validDir, err)
	}

	// Verify Zip-Slip rejection.
	var badBuf bytes.Buffer
	zw := zip.NewWriter(&badBuf)
	w, _ := zw.Create(`..\evil.txt`)
	_, _ = w.Write([]byte("nope"))
	_ = zw.Close()

	tmp := t.TempDir()
	if _, err := extractZipPayload(badBuf.Bytes(), tmp); err == nil {
		t.Fatal("expected Zip-Slip error for ..\\evil.txt")
	}

	// Verify normal extraction + embedded payload integrity.
	var goodBuf bytes.Buffer
	gz := zip.NewWriter(&goodBuf)
	fw, _ := gz.Create("SNC-Client.exe")
	_, _ = fw.Write([]byte("stub"))
	_ = gz.Close()

	n, err := extractZipPayload(goodBuf.Bytes(), tmp)
	if err != nil || n != 1 {
		t.Fatalf("extractZipPayload failed: n=%d err=%v", n, err)
	}

	// Check real embedded snc-client.zip has all core runtime files.
	r, err := zip.NewReader(bytes.NewReader(embeddedPayload), int64(len(embeddedPayload)))
	if err != nil {
		t.Fatalf("embeddedPayload zip invalid: %v", err)
	}
	seen := make(map[string]bool)
	for _, f := range r.File {
		seen[strings.ToLower(filepath.Base(f.Name))] = true
	}
	for _, req := range []string{"snc-client.exe", "snc-service.exe", "snc-singbox.exe", "xray.exe", "wintun.dll", "manifest_sha256.txt"} {
		if !seen[req] {
			t.Errorf("embedded payload missing %s", req)
		}
	}
}

func TestInstallerWindowCreatesAllChildControls(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	icc := initCommonControlsEx{dwSize: uint32(unsafe.Sizeof(initCommonControlsEx{})), dwICC: 0x00000020}
	_, _, _ = procInitCommonControls.Call(uintptr(unsafe.Pointer(&icc)))

	hInst, _, _ := procGetModuleHandleW.Call(0)
	u := &installerUI{
		uninstallMode: false,
		installDir:    defaultInstallDir,
		hInst:         hInst,
		hFont:         createFont(15, 400),
		hBoldFont:     createFont(18, 700),
	}
	prev := globalUI
	globalUI = u
	defer func() { globalUI = prev }()

	clsName, _ := windows.UTF16PtrFromString("SNCNexusSetupTestHiddenWnd")
	wc := wndClassExW{
		cbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
		lpfnWndProc:   syscall.NewCallback(setupWndProc),
		hInstance:     hInst,
		lpszClassName: clsName,
	}
	_, _, _ = procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))

	titlePtr, _ := windows.UTF16PtrFromString("HiddenTest")
	// Omit wsVisible so the test window never flashes on screen.
	hwnd, _, err := procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(clsName)),
		uintptr(unsafe.Pointer(titlePtr)),
		uintptr(wsCaption|wsSysMenu),
		0, 0, 560, 365,
		0, 0, hInst, 0,
	)
	if hwnd == 0 {
		t.Fatalf("CreateWindowExW failed: %v", err)
	}
	procDestroyWindow := user32.NewProc("DestroyWindow")
	defer procDestroyWindow.Call(hwnd)

	checks := []struct {
		name string
		h    uintptr
	}{
		{"hwnd", u.hwnd},
		{"editDir", u.editDir},
		{"chkDesktop", u.chkDesktop},
		{"chkLaunch", u.chkLaunch},
		{"progress", u.progress},
		{"lblStatus", u.lblStatus},
		{"btnAction", u.btnAction},
		{"btnClose", u.btnClose},
	}
	for _, c := range checks {
		if c.h == 0 {
			t.Errorf("control %s HWND is 0 (WM_CREATE child creation failed)", c.name)
		}
	}
	if got := getWndText(u.editDir); got != defaultInstallDir {
		t.Errorf("editDir text = %q, want %q", got, defaultInstallDir)
	}
	hIcon, _, _ := procLoadImageW.Call(hInst, 1, 1, 32, 32, 0)
	if hIcon == 0 {
		t.Errorf("embedded RT_GROUP_ICON resource ID 1 failed to load from rsrc_windows_amd64.syso")
	}
}
