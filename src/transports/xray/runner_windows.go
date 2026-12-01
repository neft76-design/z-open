//go:build windows

package xray

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	iphlpapi                        = windows.NewLazySystemDLL("iphlpapi.dll")
	procConvertInterfaceIndexToLuid = iphlpapi.NewProc("ConvertInterfaceIndexToLuid")
	procGetIpForwardTable           = iphlpapi.NewProc("GetIpForwardTable")
)

// TunInterface describes a live Windows Wintun interface.
type TunInterface struct {
	Name  string
	Index int
	LUID  uint64
}

// UplinkInterface describes the active physical IPv4 network adapter and default gateway.
type UplinkInterface struct {
	Name      string
	Index     int
	GatewayIP string
}

// Runner supervises an xray.exe or snc-singbox.exe child process with JSON config
// piped via stdin so no VPN secrets are written to disk.
type Runner struct {
	exePath   string
	isSingBox bool

	mu      sync.Mutex
	cmd     *exec.Cmd
	doneCh  chan struct{}
	running atomic.Bool
}

func NewRunner(exePath string) *Runner {
	return &Runner{exePath: exePath}
}

func NewSingBoxRunner(exePath string) *Runner {
	return &Runner{exePath: exePath, isSingBox: true}
}

func (r *Runner) engineArgs(validate bool) []string {
	if r.isSingBox {
		if validate {
			return []string{"test"}
		}
		return []string{"run"}
	}
	if validate {
		return []string{"run", "-test", "-c", "stdin:"}
	}
	return []string{"run", "-c", "stdin:"}
}

// ValidateConfig validates configJSON without starting TUN or network I/O.
func (r *Runner) ValidateConfig(ctx context.Context, configJSON []byte) (string, error) {
	cmd := exec.CommandContext(ctx, r.exePath, r.engineArgs(true)...)
	cmd.Dir = filepath.Dir(r.exePath)
	cmd.Stdin = bytes.NewReader(configJSON)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("transport config validation failed: %w: %s", err, string(out))
	}
	return string(out), nil
}

// Start launches xray.exe or snc-singbox.exe with configJSON piped on stdin and blocks until the named TUN
// interface is UP and its LUID is resolved.
func (r *Runner) Start(ctx context.Context, configJSON []byte, tunName string, timeout time.Duration) (*TunInterface, error) {
	r.mu.Lock()
	if r.running.Load() {
		r.mu.Unlock()
		return nil, errors.New("transport runner already started")
	}
	cmd := exec.Command(r.exePath, r.engineArgs(false)...)
	cmd.Dir = filepath.Dir(r.exePath)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		r.mu.Unlock()
		return nil, err
	}
	var logBuf bytes.Buffer
	tail := &safeTailWriter{buf: &logBuf, max: 4096}
	cmd.Stdout = io.Writer(tail)
	cmd.Stderr = io.Writer(tail)
	if err := cmd.Start(); err != nil {
		r.mu.Unlock()
		return nil, fmt.Errorf("start xray.exe: %w", err)
	}
	doneCh := make(chan struct{})
	r.cmd = cmd
	r.doneCh = doneCh
	r.running.Store(true)
	r.mu.Unlock()

	if _, err := stdin.Write(configJSON); err != nil {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
		r.running.Store(false)
		close(doneCh)
		return nil, fmt.Errorf("write xray stdin config: %w", err)
	}
	_ = stdin.Close()

	exitCh := make(chan error, 1)
	go func() {
		err := cmd.Wait()
		r.running.Store(false)
		close(doneCh)
		exitCh <- err
	}()

	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	ticker := time.NewTicker(150 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			_ = r.Stop()
			return nil, ctx.Err()
		case waitErr := <-exitCh:
			return nil, fmt.Errorf("xray.exe exited prematurely (%v): %s", waitErr, tail.String())
		case <-deadline.C:
			_ = r.Stop()
			return nil, fmt.Errorf("timed out waiting for TUN %q to come UP: %s", tunName, tail.String())
		case <-ticker.C:
			info, err := LookupInterfaceLUID(tunName)
			if err == nil && info.LUID != 0 {
				return info, nil
			}
		}
	}
}

// Stop terminates the supervised xray.exe child process and waits for exit.
func (r *Runner) Stop() error {
	r.mu.Lock()
	cmd := r.cmd
	doneCh := r.doneCh
	r.cmd = nil
	r.doneCh = nil
	r.mu.Unlock()

	if cmd == nil || cmd.Process == nil {
		return nil
	}
	_ = cmd.Process.Kill()
	if doneCh != nil {
		<-doneCh
	}
	r.running.Store(false)
	return nil
}

// IsRunning reports whether xray.exe is still alive.
func (r *Runner) IsRunning() bool {
	return r.running.Load()
}

// PID returns the active xray.exe process ID if running, or 0.
func (r *Runner) PID() uint32 {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.running.Load() || r.cmd == nil || r.cmd.Process == nil {
		return 0
	}
	return uint32(r.cmd.Process.Pid)
}

// LookupInterfaceLUID verifies that the interface is Up and resolves its NET_LUID.
func LookupInterfaceLUID(name string) (*TunInterface, error) {
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return nil, err
	}
	if iface.Flags&net.FlagUp == 0 {
		return nil, fmt.Errorf("interface %q is not UP", name)
	}
	var luid uint64
	r1, _, _ := procConvertInterfaceIndexToLuid.Call(
		uintptr(uint32(iface.Index)),
		uintptr(unsafe.Pointer(&luid)),
	)
	if r1 != 0 || luid == 0 {
		return nil, fmt.Errorf("ConvertInterfaceIndexToLuid(%s, index=%d) failed: %d", name, iface.Index, r1)
	}
	return &TunInterface{
		Name:  name,
		Index: iface.Index,
		LUID:  luid,
	}, nil
}

// ConfigureIsolatedTunRouting sets a high interface metric (e.g. 500) and an on-link
// 0.0.0.0/0 route on SNC-Pool1-TUN so IP_UNICAST_IF sockets for Pool 1 can reach any IPv4
// while unbound Pool 2 and xray.exe sockets continue using the lower-metric physical NIC.
func ConfigureIsolatedTunRouting(tun *TunInterface, metric int) error {
	if tun == nil || tun.Index <= 0 {
		return fmt.Errorf("invalid TUN interface")
	}
	if metric <= 0 {
		metric = 500
	}
	idxStr := strconv.Itoa(tun.Index)
	metricStr := strconv.Itoa(metric)

	setIf := exec.Command("netsh", "interface", "ipv4", "set", "interface", idxStr, "metric="+metricStr, "store=active")
	if out, err := setIf.CombinedOutput(); err != nil {
		return fmt.Errorf("netsh set interface metric failed: %w: %s", err, strings.TrimSpace(string(out)))
	}

	addRoute := exec.Command("netsh", "interface", "ipv4", "add", "route", "prefix=0.0.0.0/0", "interface="+idxStr, "metric="+metricStr, "store=active")
	if out, err := addRoute.CombinedOutput(); err != nil {
		setRoute := exec.Command("netsh", "interface", "ipv4", "set", "route", "prefix=0.0.0.0/0", "interface="+idxStr, "metric="+metricStr, "store=active")
		if out2, err2 := setRoute.CombinedOutput(); err2 != nil {
			return fmt.Errorf("netsh add/set TUN route failed: %v (%s) / %v (%s)", err, strings.TrimSpace(string(out)), err2, strings.TrimSpace(string(out2)))
		}
	}

	setDNS := exec.Command("netsh", "interface", "ipv4", "set", "dnsservers", "name="+idxStr, "source=static", "address=1.1.1.1", "register=none", "validate=no")
	if out, err := setDNS.CombinedOutput(); err != nil {
		return fmt.Errorf("netsh set TUN DNS failed: %w: %s", err, strings.TrimSpace(string(out)))
	}
	addDNS2 := exec.Command("netsh", "interface", "ipv4", "add", "dnsservers", "name="+idxStr, "address=8.8.8.8", "index=2", "validate=no")
	_, _ = addDNS2.CombinedOutput()
	return nil
}

type mibIpForwardRow struct {
	ForwardDest      uint32
	ForwardMask      uint32
	ForwardPolicy    uint32
	ForwardNextHop   uint32
	ForwardIfIndex   uint32
	ForwardType      uint32
	ForwardProto     uint32
	ForwardAge       uint32
	ForwardNextHopAS uint32
	ForwardMetric1   uint32
	ForwardMetric2   uint32
	ForwardMetric3   uint32
	ForwardMetric4   uint32
	ForwardMetric5   uint32
}

type ipv4RouteEntry struct {
	Dest    uint32
	Mask    uint32
	NextHop uint32
	IfIndex int
	Metric  uint32
}

type ifaceCandidate struct {
	Name       string
	Index      int
	Up         bool
	Loopback   bool
	HasIPv4    bool
}

func isVirtualTunnelIfaceName(name string) bool {
	low := strings.ToLower(strings.TrimSpace(name))
	return strings.HasPrefix(low, "snc-pool") || strings.Contains(low, "wintun")
}

func uint32ToIPv4Str(v uint32) string {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], v)
	return net.IPv4(b[0], b[1], b[2], b[3]).String()
}

func selectBestPhysicalUplink(routes []ipv4RouteEntry, ifaces []ifaceCandidate) (*UplinkInterface, error) {
	byIdx := make(map[int]ifaceCandidate, len(ifaces))
	for _, ic := range ifaces {
		byIdx[ic.Index] = ic
	}
	var best *UplinkInterface
	bestMetric := ^uint32(0)
	for _, r := range routes {
		if r.Dest != 0 || r.Mask != 0 || r.NextHop == 0 {
			continue
		}
		ic, ok := byIdx[r.IfIndex]
		if !ok || !ic.Up || ic.Loopback || isVirtualTunnelIfaceName(ic.Name) {
			continue
		}
		if best == nil || r.Metric < bestMetric {
			bestMetric = r.Metric
			best = &UplinkInterface{
				Name:      ic.Name,
				Index:     ic.Index,
				GatewayIP: uint32ToIPv4Str(r.NextHop),
			}
		}
	}
	if best == nil {
		return nil, errors.New("no active physical IPv4 uplink with default gateway found")
	}
	return best, nil
}

// DetectPhysicalUplink discovers the active UP physical IPv4 network interface and default gateway
// (excluding loopback and SNC/Wintun virtual adapters) for system-wide VPN bypass and outbound binding.
func DetectPhysicalUplink() (*UplinkInterface, error) {
	var size uint32
	r1, _, _ := procGetIpForwardTable.Call(0, uintptr(unsafe.Pointer(&size)), 1)
	if size == 0 {
		return nil, fmt.Errorf("GetIpForwardTable size query failed: %d", r1)
	}
	buf := make([]byte, size)
	r1, _, _ = procGetIpForwardTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 1)
	if r1 != 0 {
		return nil, fmt.Errorf("GetIpForwardTable failed: %d", r1)
	}
	if len(buf) < 4 {
		return nil, errors.New("GetIpForwardTable returned truncated buffer")
	}
	numEntries := binary.LittleEndian.Uint32(buf[0:4])
	rowSize := int(unsafe.Sizeof(mibIpForwardRow{}))
	routes := make([]ipv4RouteEntry, 0, numEntries)
	for i := uint32(0); i < numEntries; i++ {
		off := 4 + int(i)*rowSize
		if off+rowSize > len(buf) {
			break
		}
		row := (*mibIpForwardRow)(unsafe.Pointer(&buf[off]))
		routes = append(routes, ipv4RouteEntry{
			Dest:    row.ForwardDest,
			Mask:    row.ForwardMask,
			NextHop: row.ForwardNextHop,
			IfIndex: int(row.ForwardIfIndex),
			Metric:  row.ForwardMetric1,
		})
	}

	netIfs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	cands := make([]ifaceCandidate, 0, len(netIfs))
	for _, ni := range netIfs {
		hasV4 := false
		if addrs, aErr := ni.Addrs(); aErr == nil {
			for _, a := range addrs {
				if ipn, ok := a.(*net.IPNet); ok && ipn.IP != nil && ipn.IP.To4() != nil {
					hasV4 = true
					break
				}
			}
		}
		cands = append(cands, ifaceCandidate{
			Name:     ni.Name,
			Index:    ni.Index,
			Up:       ni.Flags&net.FlagUp != 0,
			Loopback: ni.Flags&net.FlagLoopback != 0,
			HasIPv4:  hasV4,
		})
	}
	return selectBestPhysicalUplink(routes, cands)
}

func collectSystemWideBypassIPs(vpnServerIPs []string) []string {
	seen := make(map[string]bool)
	out := make([]string, 0, len(vpnServerIPs)+1)
	add := func(raw string) {
		ip := net.ParseIP(strings.TrimSpace(raw))
		if ip == nil || ip.To4() == nil || ip.IsLoopback() {
			return
		}
		s := ip.To4().String()
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	for _, s := range vpnServerIPs {
		add(s)
	}
	// Russian DIRECT DNS (Split-DNS) must also bypass the 0.0.0.0/1 TUN route via physical uplink.
	add("77.88.8.8")
	return out
}

// ConfigureSystemWideTunRouting installs split-default routes (0.0.0.0/1 + 128.0.0.0/1, store=active)
// on pool1's TUN interface so ALL Windows traffic enters VPN immediately without altering or deleting
// the native 0.0.0.0/0 physical gateway route, while adding /32 bypass host routes for VPN servers & 77.88.8.8.
func ConfigureSystemWideTunRouting(tun *TunInterface, uplink *UplinkInterface, vpnServerIPs []string) error {
	if tun == nil || tun.Index <= 0 {
		return fmt.Errorf("invalid TUN interface")
	}
	if uplink == nil || uplink.Index <= 0 || strings.TrimSpace(uplink.GatewayIP) == "" {
		return fmt.Errorf("invalid physical uplink interface")
	}
	tunIdx := strconv.Itoa(tun.Index)
	upIdx := strconv.Itoa(uplink.Index)

	// 1. Add /32 host routes on physical uplink FIRST so VPN servers & 77.88.8.8 never lose connectivity.
	for _, ip := range collectSystemWideBypassIPs(vpnServerIPs) {
		prefix := ip + "/32"
		addHost := exec.Command("netsh", "interface", "ipv4", "add", "route", "prefix="+prefix, "interface="+upIdx, "nexthop="+uplink.GatewayIP, "metric=1", "store=active")
		if out, err := addHost.CombinedOutput(); err != nil {
			setHost := exec.Command("netsh", "interface", "ipv4", "set", "route", "prefix="+prefix, "interface="+upIdx, "nexthop="+uplink.GatewayIP, "metric=1", "store=active")
			if out2, err2 := setHost.CombinedOutput(); err2 != nil {
				return fmt.Errorf("netsh add/set bypass host route %s failed: %v (%s) / %v (%s)", prefix, err, strings.TrimSpace(string(out)), err2, strings.TrimSpace(string(out2)))
			}
		}
	}

	// 2. Configure low metric (5) and Split-DNS targets on pool1 TUN.
	setIf := exec.Command("netsh", "interface", "ipv4", "set", "interface", tunIdx, "metric=5", "store=active")
	if out, err := setIf.CombinedOutput(); err != nil {
		return fmt.Errorf("netsh set system-wide TUN metric failed: %w: %s", err, strings.TrimSpace(string(out)))
	}
	setDNS := exec.Command("netsh", "interface", "ipv4", "set", "dnsservers", "name="+tunIdx, "source=static", "address=1.1.1.1", "register=none", "validate=no")
	if out, err := setDNS.CombinedOutput(); err != nil {
		return fmt.Errorf("netsh set system-wide TUN DNS failed: %w: %s", err, strings.TrimSpace(string(out)))
	}
	addDNS2 := exec.Command("netsh", "interface", "ipv4", "add", "dnsservers", "name="+tunIdx, "address=8.8.8.8", "index=2", "validate=no")
	_, _ = addDNS2.CombinedOutput()

	// 3. Install active split-default routes (0.0.0.0/1 + 128.0.0.0/1) on TUN without touching native 0.0.0.0/0.
	for _, prefix := range []string{"0.0.0.0/1", "128.0.0.0/1"} {
		addR := exec.Command("netsh", "interface", "ipv4", "add", "route", "prefix="+prefix, "interface="+tunIdx, "metric=5", "store=active")
		if out, err := addR.CombinedOutput(); err != nil {
			setR := exec.Command("netsh", "interface", "ipv4", "set", "route", "prefix="+prefix, "interface="+tunIdx, "metric=5", "store=active")
			if out2, err2 := setR.CombinedOutput(); err2 != nil {
				return fmt.Errorf("netsh add/set system-wide route %s failed: %v (%s) / %v (%s)", prefix, err, strings.TrimSpace(string(out)), err2, strings.TrimSpace(string(out2)))
			}
		}
	}
	return nil
}

// CleanupSystemWideBypassRoutes removes transient store=active /32 host routes installed on the physical uplink.
func CleanupSystemWideBypassRoutes(uplink *UplinkInterface, vpnServerIPs []string) {
	if uplink == nil || uplink.Index <= 0 {
		return
	}
	upIdx := strconv.Itoa(uplink.Index)
	for _, ip := range collectSystemWideBypassIPs(vpnServerIPs) {
		del := exec.Command("netsh", "interface", "ipv4", "delete", "route", "prefix="+ip+"/32", "interface="+upIdx, "store=active")
		_, _ = del.CombinedOutput()
	}
}

type safeTailWriter struct {
	mu  sync.Mutex
	buf *bytes.Buffer
	max int
}

func (w *safeTailWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.buf.Write(p)
	if w.buf.Len() > w.max {
		b := w.buf.Bytes()
		keep := append([]byte(nil), b[len(b)-w.max:]...)
		w.buf.Reset()
		w.buf.Write(keep)
	}
	return len(p), nil
}

func (w *safeTailWriter) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.String()
}
