//go:build windows

package ipc

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unsafe"

	"github.com/vital/snc/drivers/wfp"
	"golang.org/x/sys/windows"
)

// ControlPipeName is the authenticated local Named Pipe endpoint exposed by SNCNetworkController.
const ControlPipeName = `\\.\pipe\SNCNetworkController_v1`

var (
	kernel32                = windows.NewLazySystemDLL("kernel32.dll")
	procCreateNamedPipeW    = kernel32.NewProc("CreateNamedPipeW")
	procConnectNamedPipe    = kernel32.NewProc("ConnectNamedPipe")
	procDisconnectNamedPipe = kernel32.NewProc("DisconnectNamedPipe")
	procWaitNamedPipeW      = kernel32.NewProc("WaitNamedPipeW")
	procFlushFileBuffers    = kernel32.NewProc("FlushFileBuffers")
	procGetOverlappedResult = kernel32.NewProc("GetOverlappedResult")
	procCancelIoEx          = kernel32.NewProc("CancelIoEx")
)

const (
	pipeAccessDuplex       = 0x00000003
	fileFlagOverlapped     = 0x40000000
	pipeTypeMessage        = 0x00000004
	pipeReadModeMessage    = 0x00000002
	pipeWait               = 0x00000000
	pipeUnlimitedInstances = 255
	pipeErrIoPending       = 997
	pipeErrConnected       = 535
)

// ControlRequest defines a local admin command sent over the Named Pipe IPC.
type ControlRequest struct {
	Cmd                string   `json:"cmd"`                            // status | stop-pool | start-pool | zapret-status | zapret-apply-strategy | zapret-toggle | zapret-probe-start | zapret-probe-status | zapret-probe-cancel
	PoolID             string   `json:"pool_id,omitempty"`              // pool1, pool2, ...
	StrategyID         string   `json:"strategy_id,omitempty"`          // Flowseal strategy ID
	CustomArgs         string   `json:"custom_args,omitempty"`          // Optional custom winws.exe args
	Enabled            *bool    `json:"enabled,omitempty"`              // Toggle DPI-Direct
	ProbeMode          string   `json:"probe_mode,omitempty"`           // quick | deep | current
	CheckFreeze16KB    bool     `json:"check_freeze_16kb,omitempty"`    // Enable 16-20 KB TCP freeze check
	StopOnFirstPerfect bool     `json:"stop_on_first_perfect,omitempty"` // Stop early once a 100% strategy is found
	TestURLs           []string `json:"test_urls,omitempty"`            // Custom probe URLs/domains
}

// PoolRuntimeStatus reports live state, liveness probe metrics, and counters for a single VPN pool.
type PoolRuntimeStatus struct {
	ID            string `json:"id"`
	TunName       string `json:"tun_name"`
	LocalIP       string `json:"local_ip"`
	Up            bool   `json:"up"`
	Paused        bool   `json:"paused"`
	IfIndex       int    `json:"if_index"`
	XrayPID       uint32 `json:"xray_pid"`
	TxBytes       uint64 `json:"tx_bytes"`
	RxBytes       uint64 `json:"rx_bytes"`
	Reachable     bool   `json:"reachable"`
	Degraded      bool   `json:"degraded"`
	LatencyMs     int    `json:"latency_ms"`
	HealthError   string `json:"health_error,omitempty"`
	LastCheckedAt string `json:"last_checked_at,omitempty"`
}

// NetworkHealthStatus reports real end-to-end physical uplink, direct DNS, bypass route,
// Windows ephemeral port pressure, and automatic self-heal telemetry.
type NetworkHealthStatus struct {
	UplinkOnline        bool   `json:"uplink_online"`
	UplinkName          string `json:"uplink_name,omitempty"`
	UplinkIfIndex       int    `json:"uplink_if_index,omitempty"`
	UplinkGateway       string `json:"uplink_gateway,omitempty"`
	UplinkTxBytes       uint64 `json:"uplink_tx_bytes"`
	UplinkRxBytes       uint64 `json:"uplink_rx_bytes"`
	DirectReachable     bool   `json:"direct_reachable"`
	DirectLatencyMs     int    `json:"direct_latency_ms"`
	DirectError         string `json:"direct_error,omitempty"`
	BypassRoutesOK      bool   `json:"bypass_routes_ok"`
	EphemeralTCPUsed    int    `json:"ephemeral_tcp_used"`
	EphemeralUDPUsed    int    `json:"ephemeral_udp_used"`
	EphemeralLimit      int    `json:"ephemeral_limit"`
	PortPressureWarning bool   `json:"port_pressure_warning"`
	AutoHealCount       int    `json:"auto_heal_count"`
	LastHealReason      string `json:"last_heal_reason,omitempty"`
	LastHealAt          string `json:"last_heal_at,omitempty"`
	CheckedAt           string `json:"checked_at,omitempty"`
}

// ZapretRuntimeStatus reports live state of the parallel DPI-Direct (Flowseal/winws) contour.
type ZapretRuntimeStatus struct {
	Enabled        bool   `json:"enabled"`
	Running        bool   `json:"running"`
	WinwsPID       uint32 `json:"winws_pid"`
	StrategyID     string `json:"strategy_id"`
	StrategyName   string `json:"strategy_name"`
	WinDivertState string `json:"windivert_state"`
	PhysIfIndex    int    `json:"phys_if_index"`
	DomainCount    int    `json:"domain_count"`
	LastError      string `json:"last_error,omitempty"`
}

// ZapretTargetProbeResult summarizes TLS 1.2 / TLS 1.3 / 16-20 KB freeze checks for one URL.
type ZapretTargetProbeResult struct {
	Name       string `json:"name"`
	URL        string `json:"url"`
	TLS12OK    bool   `json:"tls12_ok"`
	TLS13OK    bool   `json:"tls13_ok"`
	Freeze16KB bool   `json:"freeze_16kb"`
	LatencyMs  int    `json:"latency_ms"`
	Status     string `json:"status"` // ok | partial | ssl | freeze | error
	Detail     string `json:"detail,omitempty"`
}

// ZapretStrategyProbeResult summarizes benchmark results for a single Flowseal strategy.
type ZapretStrategyProbeResult struct {
	StrategyID     string                    `json:"strategy_id"`
	StrategyName   string                    `json:"strategy_name"`
	Summary        string                    `json:"summary"`
	QuickTier      bool                      `json:"quick_tier"`
	Score          int                       `json:"score"`
	MaxScore       int                       `json:"max_score"`
	PassedTargets  int                       `json:"passed_targets"`
	TotalTargets   int                       `json:"total_targets"`
	FreezeDetected bool                      `json:"freeze_detected"`
	AvgLatencyMs   int                       `json:"avg_latency_ms"`
	Verdict        string                    `json:"verdict"` // recommended | ok | partial | failed
	Targets        []ZapretTargetProbeResult `json:"targets,omitempty"`
	Error          string                    `json:"error,omitempty"`
}

// ZapretProbeStatus reports live progress and final ranked results of strategy auto-selection.
type ZapretProbeStatus struct {
	Running         bool                        `json:"running"`
	Mode            string                      `json:"mode"` // quick | deep | current
	Completed       int                         `json:"completed"`
	Total           int                         `json:"total"`
	CurrentStrategy string                      `json:"current_strategy,omitempty"`
	RecommendedID   string                      `json:"recommended_id,omitempty"`
	RecommendedName string                      `json:"recommended_name,omitempty"`
	Results         []ZapretStrategyProbeResult `json:"results,omitempty"`
	Error           string                      `json:"error,omitempty"`
	FinishedAt      string                      `json:"finished_at,omitempty"`
}

// ControlResponse summarizes controller health, all VPN pools, Zapret DPI-Direct, and active WFP barriers.
type ControlResponse struct {
	OK            bool                 `json:"ok"`
	Error         string               `json:"error,omitempty"`
	DPIDirectOnly bool                 `json:"dpi_direct_only,omitempty"`
	Pools         []PoolRuntimeStatus  `json:"pools,omitempty"`
	WFP           *wfp.BarrierStatus   `json:"wfp,omitempty"`
	Zapret        *ZapretRuntimeStatus `json:"zapret,omitempty"`
	ZapretProbe   *ZapretProbeStatus   `json:"zapret_probe,omitempty"`
	Health        *NetworkHealthStatus `json:"health,omitempty"`
}

// ServeControlPipe serves admin-only Named Pipe requests until ctx is canceled.
func ServeControlPipe(ctx context.Context, handler func(ControlRequest) ControlResponse) error {
	sd, err := windows.SecurityDescriptorFromString("D:(A;;GA;;;SY)(A;;GA;;;BA)")
	if err != nil {
		return fmt.Errorf("control pipe SDDL: %w", err)
	}
	sa := &windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: sd,
		InheritHandle:      0,
	}
	pipe16, err := windows.UTF16PtrFromString(ControlPipeName)
	if err != nil {
		return err
	}

	for {
		if ctx.Err() != nil {
			return nil
		}
		hPipe, _, createErr := procCreateNamedPipeW.Call(
			uintptr(unsafe.Pointer(pipe16)),
			uintptr(pipeAccessDuplex|fileFlagOverlapped),
			uintptr(pipeTypeMessage|pipeReadModeMessage|pipeWait),
			uintptr(pipeUnlimitedInstances),
			65536,
			65536,
			5000,
			uintptr(unsafe.Pointer(sa)),
		)
		if windows.Handle(hPipe) == windows.InvalidHandle || hPipe == 0 {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("CreateNamedPipeW failed: %v", createErr)
		}

		ev, evErr := windows.CreateEvent(nil, 1, 0, nil)
		if evErr != nil {
			_ = windows.CloseHandle(windows.Handle(hPipe))
			return evErr
		}

		var ov windows.Overlapped
		ov.HEvent = ev
		r1, _, connErr := procConnectNamedPipe.Call(hPipe, uintptr(unsafe.Pointer(&ov)))
		connected := false
		if r1 != 0 {
			connected = true
		} else {
			errno, _ := connErr.(windows.Errno)
			if errno == pipeErrConnected {
				connected = true
			} else if errno == pipeErrIoPending {
				waitDone := make(chan struct{})
				go func() {
					select {
					case <-ctx.Done():
						_, _, _ = procCancelIoEx.Call(hPipe, uintptr(unsafe.Pointer(&ov)))
					case <-waitDone:
					}
				}()
				_, _ = windows.WaitForSingleObject(ev, windows.INFINITE)
				close(waitDone)
				var dummy uint32
				g1, _, _ := procGetOverlappedResult.Call(hPipe, uintptr(unsafe.Pointer(&ov)), uintptr(unsafe.Pointer(&dummy)), 0)
				if g1 != 0 {
					connected = true
				}
			}
		}
		_ = windows.CloseHandle(ev)

		if !connected || ctx.Err() != nil {
			_ = windows.CloseHandle(windows.Handle(hPipe))
			if ctx.Err() != nil {
				return nil
			}
			continue
		}

		handlePipeClient(windows.Handle(hPipe), handler)
	}
}

func handlePipeClient(h windows.Handle, handler func(ControlRequest) ControlResponse) {
	defer func() {
		_, _, _ = procFlushFileBuffers.Call(uintptr(h))
		_, _, _ = procDisconnectNamedPipe.Call(uintptr(h))
		_ = windows.CloseHandle(h)
	}()

	var buf [16384]byte
	var n uint32
	if err := windows.ReadFile(h, buf[:], &n, nil); err != nil && n == 0 {
		return
	}
	line := strings.TrimSpace(string(buf[:n]))
	var req ControlRequest
	var resp ControlResponse
	if err := json.Unmarshal([]byte(line), &req); err != nil {
		resp = ControlResponse{OK: false, Error: "invalid control JSON"}
	} else {
		resp = handler(req)
	}
	payload, _ := json.Marshal(resp)
	payload = append(payload, '\n')
	var written uint32
	_ = windows.WriteFile(h, payload, &written, nil)
}

// SendControlCommand connects to the local admin-only Named Pipe and runs one RPC call.
func SendControlCommand(req ControlRequest, timeout time.Duration) (*ControlResponse, error) {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	pipe16, err := windows.UTF16PtrFromString(ControlPipeName)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(timeout)
	var h windows.Handle
	for {
		h, err = windows.CreateFile(
			pipe16,
			windows.GENERIC_READ|windows.GENERIC_WRITE,
			0,
			nil,
			windows.OPEN_EXISTING,
			0,
			0,
		)
		if err == nil && h != windows.InvalidHandle {
			break
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("connect control pipe: %w", err)
		}
		_, _, _ = procWaitNamedPipeW.Call(uintptr(unsafe.Pointer(pipe16)), 500)
		time.Sleep(100 * time.Millisecond)
	}
	defer windows.CloseHandle(h)

	payload, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	payload = append(payload, '\n')
	var written uint32
	if err := windows.WriteFile(h, payload, &written, nil); err != nil {
		return nil, fmt.Errorf("write control pipe: %w", err)
	}

	var out []byte
	var tmp [4096]byte
	for {
		var n uint32
		err := windows.ReadFile(h, tmp[:], &n, nil)
		if n > 0 {
			out = append(out, tmp[:n]...)
			if strings.Contains(string(out), "\n") {
				break
			}
		}
		if err != nil {
			if errors.Is(err, windows.ERROR_MORE_DATA) {
				continue
			}
			break
		}
	}
	scanner := bufio.NewScanner(strings.NewReader(string(out)))
	scanner.Buffer(make([]byte, 0, 64*1024), 512*1024)
	if !scanner.Scan() {
		return nil, errors.New("empty response from control pipe")
	}
	var resp ControlResponse
	if err := json.Unmarshal(scanner.Bytes(), &resp); err != nil {
		return nil, fmt.Errorf("parse control pipe response: %w", err)
	}
	return &resp, nil
}
