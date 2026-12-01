//go:build windows

package main

import (
	"context"
	"encoding/binary"
	"log"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	etwAdvapi32       = windows.NewLazySystemDLL("advapi32.dll")
	procStartTraceW   = etwAdvapi32.NewProc("StartTraceW")
	procControlTraceW = etwAdvapi32.NewProc("ControlTraceW")
	procEnableTraceEx = etwAdvapi32.NewProc("EnableTraceEx2")
	procOpenTraceW    = etwAdvapi32.NewProc("OpenTraceW")
	procProcessTrace  = etwAdvapi32.NewProc("ProcessTrace")
	procCloseTrace    = etwAdvapi32.NewProc("CloseTrace")
)

const (
	etwSessionName            = "SNC-ProcessStart-ETW"
	wnodeFlagTracedGUID       = 0x00020000
	eventTraceRealTimeMode    = 0x00000100
	eventTraceControlStop     = 1
	eventControlCodeEnable    = 1
	traceLevelInformational   = 4
	processTraceModeRealTime  = 0x00000100
	processTraceModeEventRec  = 0x10000000
	winEventKeywordProcess    = 0x10
	invalidProcessTraceHandle = ^uintptr(0)
)

// Microsoft-Windows-Kernel-Process {22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}
var guidKernelProcess = windows.GUID{
	Data1: 0x22FB2CD6,
	Data2: 0x0E7B,
	Data3: 0x422B,
	Data4: [8]byte{0xA0, 0xC7, 0x2F, 0xAD, 0x1F, 0xD0, 0xE7, 0x16},
}

type wnodeHeader struct {
	BufferSize        uint32
	ProviderId        uint32
	HistoricalContext uint64
	TimeStamp         int64
	Guid              windows.GUID
	ClientContext     uint32
	Flags             uint32
}

type eventTraceProperties struct {
	Wnode               wnodeHeader
	BufferSize          uint32
	MinimumBuffers      uint32
	MaximumBuffers      uint32
	MaximumFileSize     uint32
	LogFileMode         uint32
	FlushTimer          uint32
	EnableFlags         uint32
	AgeLimit            int32
	NumberOfBuffers     uint32
	FreeBuffers         uint32
	EventsLost          uint32
	BuffersWritten      uint32
	LogBuffersLost      uint32
	RealTimeBuffersLost uint32
	LoggerThreadId      uintptr
	LogFileNameOffset   uint32
	LoggerNameOffset    uint32
}

type eventDescriptor struct {
	Id      uint16
	Version uint8
	Channel uint8
	Level   uint8
	Opcode  uint8
	Task    uint16
	Keyword uint64
}

type eventHeader struct {
	Size            uint16
	HeaderType      uint16
	Flags           uint16
	EventProperty   uint16
	ThreadId        uint32
	ProcessId       uint32
	TimeStamp       int64
	ProviderId      windows.GUID
	EventDescriptor eventDescriptor
	KernelTime      uint32
	UserTime        uint32
	ActivityId      windows.GUID
}

type etwBufferContext struct {
	ProcessorNumber uint8
	Alignment       uint8
	LoggerId        uint16
}

type eventRecord struct {
	EventHeader     eventHeader
	BufferContext   etwBufferContext
	ExtendedDataCnt uint16
	UserDataLength  uint16
	ExtendedData    unsafe.Pointer
	UserData        unsafe.Pointer
	UserContext     uintptr
}

type eventTraceLogfileW struct {
	LogFileName   *uint16
	LoggerName    *uint16
	CurrentTime   int64
	BuffersRead   uint32
	LogFileMode   uint32
	CurrentEvent  [144]byte // EVENT_TRACE (144 bytes on amd64)
	LogfileHeader [280]byte // TRACE_LOGFILE_HEADER (280 bytes on amd64)
	BufferCb      uintptr
	BufferSize    uint32
	Filled        uint32
	EventsLost    uint32
	EventRecordCb uintptr
	IsKernelTrace uint32
	Context       uintptr
}

var (
	etwCallbackOnce syncOnceCallback
	activeEtwPidCh  chan uint32
)

type syncOnceCallback struct {
	fn uintptr
}

func getEtwCallback() uintptr {
	if etwCallbackOnce.fn == 0 {
		etwCallbackOnce.fn = syscall.NewCallback(etwEventRecordCallback)
	}
	return etwCallbackOnce.fn
}

func etwEventRecordCallback(rec *eventRecord) uintptr {
	if rec == nil || activeEtwPidCh == nil {
		return 0
	}
	// Event ID 1 = ProcessStart on Microsoft-Windows-Kernel-Process.
	// First 4 bytes of UserData hold the newly created ProcessID (uint32).
	if rec.EventHeader.EventDescriptor.Id == 1 && rec.UserData != nil && rec.UserDataLength >= 4 {
		raw := unsafe.Slice((*byte)(rec.UserData), 4)
		pid := binary.LittleEndian.Uint32(raw)
		if pid > 4 {
			select {
			case activeEtwPidCh <- pid:
			default:
			}
		}
	}
	return 0
}

func buildTracePropsBuffer() ([]byte, *eventTraceProperties) {
	hdrSize := uint32(unsafe.Sizeof(eventTraceProperties{}))
	nameBytes := uint32((len(etwSessionName) + 1) * 2)
	totalSize := hdrSize + nameBytes + 64
	buf := make([]byte, totalSize)
	props := (*eventTraceProperties)(unsafe.Pointer(&buf[0]))
	props.Wnode.BufferSize = totalSize
	props.Wnode.Flags = wnodeFlagTracedGUID
	props.Wnode.ClientContext = 1
	props.BufferSize = 64
	props.MinimumBuffers = 2
	props.MaximumBuffers = 8
	props.LogFileMode = eventTraceRealTimeMode
	props.LoggerNameOffset = hdrSize
	return buf, props
}

// startProcessStartETW starts a low-overhead real-time ETW subscription for OS ProcessStart
// events (~1-5ms latency, zero polling overhead). Returns (pidCh, true) on success, or (nil, false)
// when running without trace privileges so ProcessWatcher falls back cleanly to Toolhelp32 polling.
func startProcessStartETW(ctx context.Context) (<-chan uint32, bool) {
	namePtr, err := windows.UTF16PtrFromString(etwSessionName)
	if err != nil {
		return nil, false
	}

	// Stop any leftover session with the same name from a prior crash.
	stopBuf, stopProps := buildTracePropsBuffer()
	_, _, _ = procControlTraceW.Call(0, uintptr(unsafe.Pointer(namePtr)), uintptr(unsafe.Pointer(stopProps)), eventTraceControlStop)
	_ = stopBuf

	startBuf, startProps := buildTracePropsBuffer()
	var sessionHandle uint64
	r1, _, _ := procStartTraceW.Call(
		uintptr(unsafe.Pointer(&sessionHandle)),
		uintptr(unsafe.Pointer(namePtr)),
		uintptr(unsafe.Pointer(startProps)),
	)
	if r1 != 0 || sessionHandle == 0 {
		return nil, false
	}

	r1, _, _ = procEnableTraceEx.Call(
		uintptr(sessionHandle),
		uintptr(unsafe.Pointer(&guidKernelProcess)),
		eventControlCodeEnable,
		traceLevelInformational,
		winEventKeywordProcess,
		0,
		0,
		0,
	)
	if r1 != 0 {
		_, _, _ = procControlTraceW.Call(uintptr(sessionHandle), uintptr(unsafe.Pointer(namePtr)), uintptr(unsafe.Pointer(startProps)), eventTraceControlStop)
		return nil, false
	}

	pidCh := make(chan uint32, 256)
	activeEtwPidCh = pidCh

	var lf eventTraceLogfileW
	lf.LoggerName = namePtr
	lf.LogFileMode = processTraceModeRealTime | processTraceModeEventRec
	lf.EventRecordCb = getEtwCallback()

	traceHandle, _, _ := procOpenTraceW.Call(uintptr(unsafe.Pointer(&lf)))
	if traceHandle == 0 || traceHandle == invalidProcessTraceHandle {
		_, _, _ = procControlTraceW.Call(uintptr(sessionHandle), uintptr(unsafe.Pointer(namePtr)), uintptr(unsafe.Pointer(startProps)), eventTraceControlStop)
		return nil, false
	}

	go func() {
		<-ctx.Done()
		sBuf, sProps := buildTracePropsBuffer()
		_, _, _ = procControlTraceW.Call(uintptr(sessionHandle), uintptr(unsafe.Pointer(namePtr)), uintptr(unsafe.Pointer(sProps)), eventTraceControlStop)
		_, _, _ = procCloseTrace.Call(traceHandle)
		_ = sBuf
	}()

	go func() {
		handles := [1]uintptr{traceHandle}
		_, _, _ = procProcessTrace.Call(uintptr(unsafe.Pointer(&handles[0])), 1, 0, 0)
		_, _, _ = procCloseTrace.Call(traceHandle)
		_ = startBuf
	}()

	log.Printf("watcher: real-time ETW ProcessStart monitor active (session=%s)", etwSessionName)
	return pidCh, true
}
