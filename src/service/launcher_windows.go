//go:build windows

package main

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/vital/snc/core"
	"golang.org/x/sys/windows"
)

const (
	jobObjectExtendedLimitInformation = 9
	jobObjectLimitKillOnJobClose      = 0x00002000

	memCommit  = 0x1000
	memReserve = 0x2000
	memRelease = 0x8000
)

var (
	kernel32               = windows.NewLazySystemDLL("kernel32.dll")
	procVirtualAllocEx     = kernel32.NewProc("VirtualAllocEx")
	procVirtualFreeEx      = kernel32.NewProc("VirtualFreeEx")
	procWriteProcessMemory = kernel32.NewProc("WriteProcessMemory")
	procReadProcessMemory  = kernel32.NewProc("ReadProcessMemory")
	procCreateRemoteThread = kernel32.NewProc("CreateRemoteThread")
	procGetExitCodeThread  = kernel32.NewProc("GetExitCodeThread")
	procLoadLibraryW       = kernel32.NewProc("LoadLibraryW")
)

type jobObjectBasicLimitInformation struct {
	PerProcessUserTimeLimit int64
	PerJobUserTimeLimit     int64
	LimitFlags              uint32
	MinimumWorkingSetSize   uintptr
	MaximumWorkingSetSize   uintptr
	ActiveProcessLimit      uint32
	Affinity                uintptr
	PriorityClass           uint32
	SchedulingClass         uint32
}

type ioCounters struct {
	ReadOperationCount  uint64
	WriteOperationCount uint64
	OtherOperationCount uint64
	ReadTransferCount   uint64
	WriteTransferCount  uint64
	OtherTransferCount  uint64
}

type jobObjectExtendedLimitInfo struct {
	BasicLimitInformation jobObjectBasicLimitInformation
	IoInfo                ioCounters
	ProcessMemoryLimit    uintptr
	JobMemoryLimit        uintptr
	PeakProcessMemoryUsed uintptr
	PeakJobMemoryUsed     uintptr
}

// FindProcessPIDByName returns the PID of the first running process matching exeName (case-insensitive).
func FindProcessPIDByName(exeName string) (uint32, error) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(snap)

	var pe windows.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	if err := windows.Process32First(snap, &pe); err != nil {
		return 0, err
	}
	for {
		name := windows.UTF16ToString(pe.ExeFile[:])
		if strings.EqualFold(name, exeName) {
			return pe.ProcessID, nil
		}
		if err := windows.Process32Next(snap, &pe); err != nil {
			break
		}
	}
	return 0, fmt.Errorf("process %q not found", exeName)
}

// LaunchWithShield starts exePath in a Job Object, injects dllPath before its main thread runs,
// propagates dllPath to any spawned child processes, and optionally waits for completion.
func LaunchWithShield(exePath string, args []string, dllPath string, mode string, pol *core.PoolPolicy, tunIfIndex int, xrayPID uint32, wait bool) (int, error) {
	return LaunchPoolWithShield(0, exePath, args, dllPath, mode, pol, tunIfIndex, xrayPID, wait)
}

// LaunchPoolWithShield starts exePath bound to a specific VPN pool slot (when mode=="POOL1")
// or Direct mode (when mode=="POOL2").
func LaunchPoolWithShield(poolSlot int, exePath string, args []string, dllPath string, mode string, pol *core.PoolPolicy, tunIfIndex int, xrayPID uint32, wait bool) (int, error) {
	if mode != "POOL1" && mode != "POOL2" {
		return -1, fmt.Errorf("invalid shield mode %q", mode)
	}
	if _, err := os.Stat(dllPath); err != nil {
		return -1, fmt.Errorf("shield DLL not found at %s: %w", dllPath, err)
	}
	pools := pol.AllVpnPools()
	if poolSlot < 0 || poolSlot >= len(pools) {
		poolSlot = 0
	}
	tunIP, err := pools[poolSlot].Tun.LocalIP()
	if err != nil {
		return -1, err
	}

	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return -1, fmt.Errorf("CreateJobObject: %w", err)
	}
	defer windows.CloseHandle(job)

	var extLimit jobObjectExtendedLimitInfo
	extLimit.BasicLimitInformation.LimitFlags = jobObjectLimitKillOnJobClose
	if _, err := windows.SetInformationJobObject(
		job,
		jobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&extLimit)),
		uint32(unsafe.Sizeof(extLimit)),
	); err != nil {
		return -1, fmt.Errorf("SetInformationJobObject(limits): %w", err)
	}

	envBlock, err := buildShieldEnvBlock(poolSlot, mode, pol, pools[poolSlot].Tun.Name, tunIP, tunIfIndex, xrayPID)
	if err != nil {
		return -1, err
	}

	cmdLine := windows.ComposeCommandLine(append([]string{exePath}, args...))
	cmdLinePtr, err := windows.UTF16PtrFromString(cmdLine)
	if err != nil {
		return -1, err
	}
	exePtr, err := windows.UTF16PtrFromString(exePath)
	if err != nil {
		return -1, err
	}

	var si windows.StartupInfo
	si.Cb = uint32(unsafe.Sizeof(si))
	si.Flags = windows.STARTF_USESTDHANDLES
	si.StdInput = windows.Stdin
	si.StdOutput = windows.Stdout
	si.StdErr = windows.Stderr
	var pi windows.ProcessInformation

	flags := uint32(windows.CREATE_SUSPENDED | windows.CREATE_UNICODE_ENVIRONMENT)
	if err := windows.CreateProcess(
		exePtr,
		cmdLinePtr,
		nil,
		nil,
		true,
		flags,
		&envBlock[0],
		nil,
		&si,
		&pi,
	); err != nil {
		return -1, fmt.Errorf("CreateProcess(%s): %w", exePath, err)
	}
	defer windows.CloseHandle(pi.Thread)
	defer windows.CloseHandle(pi.Process)

	if err := windows.AssignProcessToJobObject(job, pi.Process); err != nil {
		_ = windows.TerminateProcess(pi.Process, 1)
		return -1, fmt.Errorf("AssignProcessToJobObject: %w", err)
	}

	if err := injectDLL(pi.Process, pi.ProcessId, dllPath); err != nil {
		_ = windows.TerminateProcess(pi.Process, 1)
		return -1, fmt.Errorf("initial DLL inject failed: %w", err)
	}

	// Child processes inherit snc-env-guard.dll synchronously inside Hook_CreateProcessW.
	if _, err := windows.ResumeThread(pi.Thread); err != nil {
		_ = windows.TerminateProcess(pi.Process, 1)
		return -1, fmt.Errorf("ResumeThread: %w", err)
	}

	if !wait {
		return 0, nil
	}

	_, _ = windows.WaitForSingleObject(pi.Process, windows.INFINITE)
	var exitCode uint32
	_ = windows.GetExitCodeProcess(pi.Process, &exitCode)
	return int(exitCode), nil
}

// IsShieldLoaded reports whether snc-env-guard*.dll is already mapped in pid.
func IsShieldLoaded(pid uint32) bool {
	loaded, _ := checkShieldModuleState(pid, "")
	return loaded
}

// parsePEHeaderStampAndSize parses COFF TimeDateStamp and SizeOfImage from a PE/PE32+ header buffer.
func parsePEHeaderStampAndSize(buf []byte) (timeDateStamp uint32, sizeOfImage uint32, ok bool) {
	if len(buf) < 64 || buf[0] != 'M' || buf[1] != 'Z' {
		return 0, 0, false
	}
	peOff := int(binary.LittleEndian.Uint32(buf[0x3C:0x40]))
	if peOff <= 0 || peOff > len(buf)-(24+60) {
		return 0, 0, false
	}
	hdr := buf[peOff:]
	if hdr[0] != 'P' || hdr[1] != 'E' || hdr[2] != 0 || hdr[3] != 0 {
		return 0, 0, false
	}
	optMagic := binary.LittleEndian.Uint16(hdr[24:26])
	if optMagic != 0x10B && optMagic != 0x20B {
		return 0, 0, false
	}
	stamp := binary.LittleEndian.Uint32(hdr[8:12])
	soi := binary.LittleEndian.Uint32(hdr[24+56 : 24+60])
	if soi == 0 {
		return 0, 0, false
	}
	return stamp, soi, true
}

// readPEStampAndSize reads COFF TimeDateStamp and SizeOfImage from a PE/PE32+ file on disk.
func readPEStampAndSize(path string) (uint32, uint32, bool) {
	if strings.TrimSpace(path) == "" {
		return 0, 0, false
	}
	f, err := os.Open(path)
	if err != nil {
		return 0, 0, false
	}
	defer f.Close()

	var buf [4096]byte
	n, err := f.ReadAt(buf[:], 0)
	if n < 64 && err != nil {
		return 0, 0, false
	}
	return parsePEHeaderStampAndSize(buf[:n])
}

// readPESizeOfImage reads SizeOfImage from a PE/PE32+ file header on disk.
func readPESizeOfImage(path string) (uint32, bool) {
	_, soi, ok := readPEStampAndSize(path)
	return soi, ok
}

// readRemoteModulePEStampAndSize reads the in-memory PE header of a module loaded at modBase in pid.
func readRemoteModulePEStampAndSize(pid uint32, modBase uintptr) (uint32, uint32, bool) {
	if pid == 0 || modBase == 0 {
		return 0, 0, false
	}
	enableDebugPrivilegeOnce()
	hProc, err := windows.OpenProcess(windows.PROCESS_VM_READ|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return 0, 0, false
	}
	defer windows.CloseHandle(hProc)

	var buf [4096]byte
	var nRead uintptr
	r1, _, _ := procReadProcessMemory.Call(
		uintptr(hProc),
		modBase,
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)),
		uintptr(unsafe.Pointer(&nRead)),
	)
	if r1 == 0 || nRead < 64 {
		return 0, 0, false
	}
	return parsePEHeaderStampAndSize(buf[:int(nRead)])
}

// checkShieldModuleState reports whether snc-env-guard*.dll is loaded in pid and whether
// the mapped module is stale (loaded from an .old. path, or SizeOfImage / TimeDateStamp mismatches dllPath on disk).
func checkShieldModuleState(pid uint32, dllPath string) (loaded bool, stale bool) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPMODULE|windows.TH32CS_SNAPMODULE32, pid)
	if err != nil {
		return false, false
	}
	defer windows.CloseHandle(snap)

	var me windows.ModuleEntry32
	me.Size = uint32(unsafe.Sizeof(me))
	if err := windows.Module32First(snap, &me); err != nil {
		return false, false
	}
	for {
		mod := strings.ToLower(windows.UTF16ToString(me.Module[:]))
		if strings.HasPrefix(mod, "snc-env-guard") {
			loaded = true
			exePath := strings.ToLower(windows.UTF16ToString(me.ExePath[:]))
			if strings.Contains(exePath, ".old.") {
				stale = true
			} else if strings.TrimSpace(dllPath) != "" {
				dir := filepath.Dir(dllPath)
				target := filepath.Join(dir, "snc-env-guard-x64.dll")
				if strings.Contains(mod, "x86") {
					target = filepath.Join(dir, "snc-env-guard-x86.dll")
				} else if _, stErr := os.Stat(target); stErr != nil {
					target = dllPath
				}
				if expectedStamp, expectedSOI, ok := readPEStampAndSize(target); ok {
					if me.ModBaseSize != expectedSOI {
						stale = true
					} else if expectedStamp != 0 {
						if remoteStamp, _, remoteOK := readRemoteModulePEStampAndSize(pid, me.ModBaseAddr); remoteOK && remoteStamp != expectedStamp {
							stale = true
						}
					}
				}
			}
			return loaded, stale
		}
		if err := windows.Module32Next(snap, &me); err != nil {
			break
		}
	}
	return false, false
}

var (
	debugPrivOnce sync.Once
)

func enableDebugPrivilegeOnce() {
	debugPrivOnce.Do(func() {
		var tok windows.Token
		if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &tok); err != nil {
			return
		}
		defer tok.Close()

		var luid windows.LUID
		if err := windows.LookupPrivilegeValue(nil, windows.StringToUTF16Ptr("SeDebugPrivilege"), &luid); err != nil {
			return
		}
		tp := windows.Tokenprivileges{
			PrivilegeCount: 1,
			Privileges: [1]windows.LUIDAndAttributes{
				{Luid: luid, Attributes: windows.SE_PRIVILEGE_ENABLED},
			},
		}
		_ = windows.AdjustTokenPrivileges(tok, false, &tp, 0, nil, nil)
	})
}

// InjectProcessByPID injects the bitness-matched snc-env-guard DLL into an existing process.
func InjectProcessByPID(pid uint32, dllPath string) error {
	if pid == 0 || pid == uint32(os.Getpid()) {
		return nil
	}
	enableDebugPrivilegeOnce()
	if IsShieldLoaded(pid) {
		return nil
	}
	hProc, err := windows.OpenProcess(
		windows.PROCESS_CREATE_THREAD|windows.PROCESS_QUERY_INFORMATION|windows.PROCESS_VM_OPERATION|windows.PROCESS_VM_WRITE|windows.PROCESS_VM_READ,
		false,
		pid,
	)
	if err != nil {
		return fmt.Errorf("OpenProcess(%d): %w", pid, err)
	}
	defer windows.CloseHandle(hProc)
	return injectDLL(hProc, pid, dllPath)
}

func injectDLL(hProc windows.Handle, pid uint32, dllPath string) error {
	var isWow64 bool
	if err := windows.IsWow64Process(hProc, &isWow64); err == nil && isWow64 {
		dir := filepath.Dir(dllPath)
		helperExe := filepath.Join(dir, "snc-inject-x86.exe")
		x86Dll := filepath.Join(dir, "snc-env-guard-x86.dll")
		if _, err := os.Stat(helperExe); err != nil {
			return fmt.Errorf("x86 injector helper missing at %s: %w", helperExe, err)
		}
		if _, err := os.Stat(x86Dll); err != nil {
			return fmt.Errorf("x86 shield DLL missing at %s: %w", x86Dll, err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, helperExe, strconv.FormatUint(uint64(pid), 10), x86Dll)
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("x86 helper inject(pid=%d) failed: %w (%s)", pid, err, strings.TrimSpace(string(out)))
		}
		return nil
	}

	targetDll := dllPath
	x64Sibling := filepath.Join(filepath.Dir(dllPath), "snc-env-guard-x64.dll")
	if _, err := os.Stat(x64Sibling); err == nil {
		targetDll = x64Sibling
	}

	utf16Path, err := windows.UTF16FromString(targetDll)
	if err != nil {
		return err
	}
	byteLen := uintptr(len(utf16Path) * 2)
	remoteMem, _, err := procVirtualAllocEx.Call(
		uintptr(hProc),
		0,
		byteLen,
		uintptr(memCommit|memReserve),
		uintptr(windows.PAGE_READWRITE),
	)
	if remoteMem == 0 {
		return fmt.Errorf("VirtualAllocEx failed: %v", err)
	}
	defer procVirtualFreeEx.Call(uintptr(hProc), remoteMem, 0, uintptr(memRelease))

	var written uintptr
	r1, _, err := procWriteProcessMemory.Call(
		uintptr(hProc),
		remoteMem,
		uintptr(unsafe.Pointer(&utf16Path[0])),
		byteLen,
		uintptr(unsafe.Pointer(&written)),
	)
	if r1 == 0 || written != byteLen {
		return fmt.Errorf("WriteProcessMemory failed: %v", err)
	}

	loadLibAddr := procLoadLibraryW.Addr()
	hThread, _, err := procCreateRemoteThread.Call(
		uintptr(hProc),
		0,
		0,
		loadLibAddr,
		remoteMem,
		0,
		0,
	)
	if hThread == 0 {
		return fmt.Errorf("CreateRemoteThread(LoadLibraryW) failed: %v", err)
	}
	defer windows.CloseHandle(windows.Handle(hThread))

	waitRes, _ := windows.WaitForSingleObject(windows.Handle(hThread), 15000)
	if waitRes != windows.WAIT_OBJECT_0 {
		return fmt.Errorf("LoadLibraryW remote thread wait=%d", waitRes)
	}
	var modExit uint32
	r2, _, _ := procGetExitCodeThread.Call(hThread, uintptr(unsafe.Pointer(&modExit)))
	if r2 == 0 || modExit == 0 {
		return fmt.Errorf("remote LoadLibraryW returned NULL")
	}
	return nil
}

func buildShieldEnvBlock(poolSlot int, mode string, pol *core.PoolPolicy, tunName string, tunIP string, tunIfIndex int, xrayPID uint32) ([]uint16, error) {
	var vars []string
	for _, entry := range os.Environ() {
		upper := strings.ToUpper(entry)
		if strings.HasPrefix(upper, "SNC_") {
			continue
		}
		vars = append(vars, entry)
	}
	vars = append(vars,
		"SNC_POOL_MODE="+mode,
		"SNC_TUN_IP="+tunIP,
		fmt.Sprintf("SNC_TUN_IFINDEX=%d", tunIfIndex),
		"SNC_TUN_NAME="+tunName,
		fmt.Sprintf("SNC_XRAY_PID=%d", xrayPID),
		fmt.Sprintf("SNC_POOL_SLOT=%d", poolSlot),
	)
	if mode == "POOL2" && len(pol.VpnServerIPs) > 0 {
		ip := net.ParseIP(strings.TrimSpace(pol.VpnServerIPs[0])).To4()
		if ip != nil {
			var keyBytes [4]byte
			if _, err := rand.Read(keyBytes[:]); err != nil {
				return nil, err
			}
			key := binary.LittleEndian.Uint32(keyBytes[:])
			// Network-order uint32 matches MIB_TCPROW/MIB_UDPROW dwRemoteAddr.
			ipNetU32 := binary.LittleEndian.Uint32(ip)
			mask := ipNetU32 ^ key
			vars = append(vars,
				fmt.Sprintf("SNC_HIDE_V4_KEY=%08x", key),
				fmt.Sprintf("SNC_HIDE_V4_MASK=%08x", mask),
			)
		}
	}

	var block []uint16
	for _, v := range vars {
		u16, err := windows.UTF16FromString(v)
		if err != nil {
			return nil, err
		}
		block = append(block, u16...)
	}
	block = append(block, 0)
	return block, nil
}
