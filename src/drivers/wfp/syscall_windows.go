//go:build windows

package wfp

import (
	"errors"
	"fmt"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	fwpuclnt = windows.NewLazySystemDLL("fwpuclnt.dll")

	procFwpmEngineOpen0              = fwpuclnt.NewProc("FwpmEngineOpen0")
	procFwpmEngineClose0             = fwpuclnt.NewProc("FwpmEngineClose0")
	procFwpmTransactionBegin0        = fwpuclnt.NewProc("FwpmTransactionBegin0")
	procFwpmTransactionCommit0       = fwpuclnt.NewProc("FwpmTransactionCommit0")
	procFwpmTransactionAbort0        = fwpuclnt.NewProc("FwpmTransactionAbort0")
	procFwpmProviderGetByKey0        = fwpuclnt.NewProc("FwpmProviderGetByKey0")
	procFwpmProviderAdd0             = fwpuclnt.NewProc("FwpmProviderAdd0")
	procFwpmProviderDeleteByKey0     = fwpuclnt.NewProc("FwpmProviderDeleteByKey0")
	procFwpmSubLayerGetByKey0        = fwpuclnt.NewProc("FwpmSubLayerGetByKey0")
	procFwpmSubLayerAdd0             = fwpuclnt.NewProc("FwpmSubLayerAdd0")
	procFwpmSubLayerDeleteByKey0     = fwpuclnt.NewProc("FwpmSubLayerDeleteByKey0")
	procFwpmFilterAdd0               = fwpuclnt.NewProc("FwpmFilterAdd0")
	procFwpmFilterDeleteById0        = fwpuclnt.NewProc("FwpmFilterDeleteById0")
	procFwpmFilterDeleteByKey0       = fwpuclnt.NewProc("FwpmFilterDeleteByKey0")
	procFwpmFilterCreateEnumHandle0  = fwpuclnt.NewProc("FwpmFilterCreateEnumHandle0")
	procFwpmFilterEnum0              = fwpuclnt.NewProc("FwpmFilterEnum0")
	procFwpmFilterDestroyEnumHandle0 = fwpuclnt.NewProc("FwpmFilterDestroyEnumHandle0")
	procFwpmGetAppIdFromFileName0    = fwpuclnt.NewProc("FwpmGetAppIdFromFileName0")
	procFwpmFreeMemory0              = fwpuclnt.NewProc("FwpmFreeMemory0")
)

type wfpCallError struct {
	Name string
	Code uint32
}

func (e *wfpCallError) Error() string {
	return fmt.Sprintf("%s failed: 0x%08x", e.Name, e.Code)
}

func isAppFileMissingErr(err error) bool {
	if err == nil {
		return false
	}
	if os.IsNotExist(err) {
		return true
	}
	var ce *wfpCallError
	if errors.As(err, &ce) {
		switch ce.Code {
		case uint32(windows.ERROR_FILE_NOT_FOUND),
			uint32(windows.ERROR_PATH_NOT_FOUND),
			uint32(windows.ERROR_INVALID_DRIVE),
			uint32(windows.ERROR_NOT_READY):
			return true
		}
	}
	return false
}

func wfpErr(name string, r1 uintptr) error {
	if r1 == 0 {
		return nil
	}
	return &wfpCallError{Name: name, Code: uint32(r1)}
}

func fwpmEngineOpen(session *FWPM_SESSION0) (uintptr, error) {
	var handle uintptr
	r1, _, _ := procFwpmEngineOpen0.Call(
		0,
		uintptr(RPC_C_AUTHN_DEFAULT),
		0,
		uintptr(unsafe.Pointer(session)),
		uintptr(unsafe.Pointer(&handle)),
	)
	if err := wfpErr("FwpmEngineOpen0", r1); err != nil {
		return 0, err
	}
	return handle, nil
}

func fwpmEngineClose(handle uintptr) error {
	if handle == 0 {
		return nil
	}
	r1, _, _ := procFwpmEngineClose0.Call(handle)
	return wfpErr("FwpmEngineClose0", r1)
}

func fwpmTransactionBegin(handle uintptr, flags uint32) error {
	r1, _, _ := procFwpmTransactionBegin0.Call(handle, uintptr(flags))
	return wfpErr("FwpmTransactionBegin0", r1)
}

func fwpmTransactionCommit(handle uintptr) error {
	r1, _, _ := procFwpmTransactionCommit0.Call(handle)
	return wfpErr("FwpmTransactionCommit0", r1)
}

func fwpmTransactionAbort(handle uintptr) error {
	r1, _, _ := procFwpmTransactionAbort0.Call(handle)
	return wfpErr("FwpmTransactionAbort0", r1)
}

func fwpmProviderExists(handle uintptr, key *windows.GUID) (bool, error) {
	var ptr unsafe.Pointer
	r1, _, _ := procFwpmProviderGetByKey0.Call(handle, uintptr(unsafe.Pointer(key)), uintptr(unsafe.Pointer(&ptr)))
	if r1 == 0 {
		if ptr != nil {
			procFwpmFreeMemory0.Call(uintptr(unsafe.Pointer(&ptr)))
		}
		return true, nil
	}
	if r1 == FWP_E_PROVIDER_NOT_FOUND {
		return false, nil
	}
	return false, wfpErr("FwpmProviderGetByKey0", r1)
}

func fwpmProviderAdd(handle uintptr, provider *FWPM_PROVIDER0) error {
	r1, _, _ := procFwpmProviderAdd0.Call(handle, uintptr(unsafe.Pointer(provider)), 0)
	if r1 == FWP_E_ALREADY_EXISTS {
		return nil
	}
	return wfpErr("FwpmProviderAdd0", r1)
}

func fwpmProviderDeleteByKey(handle uintptr, key *windows.GUID) error {
	r1, _, _ := procFwpmProviderDeleteByKey0.Call(handle, uintptr(unsafe.Pointer(key)))
	if r1 == FWP_E_PROVIDER_NOT_FOUND {
		return nil
	}
	return wfpErr("FwpmProviderDeleteByKey0", r1)
}

func fwpmSubLayerExists(handle uintptr, key *windows.GUID) (bool, error) {
	var ptr unsafe.Pointer
	r1, _, _ := procFwpmSubLayerGetByKey0.Call(handle, uintptr(unsafe.Pointer(key)), uintptr(unsafe.Pointer(&ptr)))
	if r1 == 0 {
		if ptr != nil {
			procFwpmFreeMemory0.Call(uintptr(unsafe.Pointer(&ptr)))
		}
		return true, nil
	}
	if r1 == FWP_E_SUBLAYER_NOT_FOUND {
		return false, nil
	}
	return false, wfpErr("FwpmSubLayerGetByKey0", r1)
}

func fwpmSubLayerAdd(handle uintptr, subLayer *FWPM_SUBLAYER0) error {
	r1, _, _ := procFwpmSubLayerAdd0.Call(handle, uintptr(unsafe.Pointer(subLayer)), 0)
	if r1 == FWP_E_ALREADY_EXISTS {
		return nil
	}
	return wfpErr("FwpmSubLayerAdd0", r1)
}

func fwpmSubLayerDeleteByKey(handle uintptr, key *windows.GUID) error {
	r1, _, _ := procFwpmSubLayerDeleteByKey0.Call(handle, uintptr(unsafe.Pointer(key)))
	if r1 == FWP_E_SUBLAYER_NOT_FOUND {
		return nil
	}
	return wfpErr("FwpmSubLayerDeleteByKey0", r1)
}

func fwpmFilterAdd(handle uintptr, filter *FWPM_FILTER0) (uint64, error) {
	var id uint64
	r1, _, _ := procFwpmFilterAdd0.Call(handle, uintptr(unsafe.Pointer(filter)), 0, uintptr(unsafe.Pointer(&id)))
	if err := wfpErr("FwpmFilterAdd0", r1); err != nil {
		return 0, err
	}
	return id, nil
}

func fwpmFilterDeleteById(handle uintptr, id uint64) error {
	r1, _, _ := procFwpmFilterDeleteById0.Call(handle, uintptr(id))
	if r1 == FWP_E_FILTER_NOT_FOUND {
		return nil
	}
	return wfpErr("FwpmFilterDeleteById0", r1)
}

func fwpmFilterDeleteByKey(handle uintptr, key *windows.GUID) error {
	r1, _, _ := procFwpmFilterDeleteByKey0.Call(handle, uintptr(unsafe.Pointer(key)))
	if r1 == FWP_E_FILTER_NOT_FOUND {
		return nil
	}
	return wfpErr("FwpmFilterDeleteByKey0", r1)
}

func fwpmFilterCreateEnumHandle(handle uintptr, tmpl *FWPM_FILTER_ENUM_TEMPLATE0) (uintptr, error) {
	var enumHandle uintptr
	r1, _, _ := procFwpmFilterCreateEnumHandle0.Call(
		handle,
		uintptr(unsafe.Pointer(tmpl)),
		uintptr(unsafe.Pointer(&enumHandle)),
	)
	if err := wfpErr("FwpmFilterCreateEnumHandle0", r1); err != nil {
		return 0, err
	}
	return enumHandle, nil
}

func fwpmFilterEnum(handle uintptr, enumHandle uintptr, numRequested uint32) ([]*FWPM_FILTER0, unsafe.Pointer, error) {
	var entries **FWPM_FILTER0
	var returned uint32
	r1, _, _ := procFwpmFilterEnum0.Call(
		handle,
		enumHandle,
		uintptr(numRequested),
		uintptr(unsafe.Pointer(&entries)),
		uintptr(unsafe.Pointer(&returned)),
	)
	if err := wfpErr("FwpmFilterEnum0", r1); err != nil {
		return nil, nil, err
	}
	if returned == 0 || entries == nil {
		return nil, nil, nil
	}
	slice := unsafe.Slice(entries, returned)
	return slice, unsafe.Pointer(&entries), nil
}

func fwpmFilterDestroyEnumHandle(handle uintptr, enumHandle uintptr) error {
	if enumHandle == 0 {
		return nil
	}
	r1, _, _ := procFwpmFilterDestroyEnumHandle0.Call(handle, enumHandle)
	return wfpErr("FwpmFilterDestroyEnumHandle0", r1)
}

func fwpmGetAppIdFromFileName(path string) (*FWP_BYTE_BLOB, error) {
	p16, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	var blob *FWP_BYTE_BLOB
	r1, _, _ := procFwpmGetAppIdFromFileName0.Call(
		uintptr(unsafe.Pointer(p16)),
		uintptr(unsafe.Pointer(&blob)),
	)
	if err := wfpErr("FwpmGetAppIdFromFileName0", r1); err != nil {
		return nil, err
	}
	return blob, nil
}

// fwpmFreeMemoryPtr frees a WFP-allocated pointer by passing the address of that pointer (void**).
func fwpmFreeMemoryPtr(addrOfPtr unsafe.Pointer) {
	if addrOfPtr != nil {
		procFwpmFreeMemory0.Call(uintptr(addrOfPtr))
	}
}
