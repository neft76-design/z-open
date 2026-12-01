//go:build windows

package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
)

var (
	iphlpapi                 = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetAdaptersAddresses = iphlpapi.NewProc("GetAdaptersAddresses")
	procGetExtendedTcpTable  = iphlpapi.NewProc("GetExtendedTcpTable")
	procGetExtendedUdpTable  = iphlpapi.NewProc("GetExtendedUdpTable")
	ws2_32                   = windows.NewLazySystemDLL("ws2_32.dll")
	procGetAddrInfoW         = ws2_32.NewProc("GetAddrInfoW")
	procFreeAddrInfoW        = ws2_32.NewProc("FreeAddrInfoW")
	procGetAddrInfoExW       = ws2_32.NewProc("GetAddrInfoExW")
	procFreeAddrInfoExW      = ws2_32.NewProc("FreeAddrInfoExW")
)

type localAddrinfoW struct {
	Flags     int32
	Family    int32
	Socktype  int32
	Protocol  int32
	Addrlen   uintptr
	Canonname *uint16
	Addr      *syscall.RawSockaddrInet4
	Next      *localAddrinfoW
}

type localAddrinfoExW struct {
	Flags     int32
	Family    int32
	Socktype  int32
	Protocol  int32
	Addrlen   uintptr
	Canonname *uint16
	Addr      *syscall.RawSockaddrInet4
	Blob      uintptr
	Bloblen   uintptr
	Provider  *windows.GUID
	Next      *localAddrinfoExW
}

type wsaMsg struct {
	Name          uintptr
	Namelen       int32
	LpBuffers     *windows.WSABuf
	DwBufferCount uint32
	Control       windows.WSABuf
	DwFlags       uint32
}

var wsaidWSASendMsg = windows.GUID{
	Data1: 0xa441e712,
	Data2: 0x754f,
	Data3: 0x43ca,
	Data4: [8]byte{0x84, 0xa7, 0x0d, 0xee, 0x44, 0xcf, 0x60, 0x6d},
}

type probeReport struct {
	Mode             string       `json:"mode"`
	PID              int          `json:"pid"`
	Attempts         int          `json:"attempts,omitempty"`
	DnsResolved      bool         `json:"dns_resolved"`
	DnsError         string       `json:"dns_error,omitempty"`
	HttpOk           bool         `json:"http_ok"`
	HttpError        string       `json:"http_error,omitempty"`
	LocalIP          string       `json:"local_ip,omitempty"`
	ExternalIPHash   string       `json:"external_ip_hash,omitempty"`
	GetAddrInfoExOk  bool         `json:"getaddrinfoex_ok,omitempty"`
	GetAddrInfoExErr string       `json:"getaddrinfoex_error,omitempty"`
	WSASendMsgOk     bool         `json:"wsasendmsg_ok,omitempty"`
	WSASendMsgLocal  string       `json:"wsasendmsg_local_ip,omitempty"`
	WSASendMsgErr    string       `json:"wsasendmsg_error,omitempty"`
	BindTunAttemptOk bool         `json:"bind_tun_attempt_ok"`
	BindTunError     string       `json:"bind_tun_error,omitempty"`
	VisibleAdapters  []string     `json:"visible_adapters"`
	SawTunAdapter    bool         `json:"saw_tun_adapter"`
	SawEthernet      bool         `json:"saw_ethernet"`
	TcpRowCount      int          `json:"tcp_row_count"`
	UdpRowCount      int          `json:"udp_row_count"`
	SawForbiddenPid  bool         `json:"saw_forbidden_pid"`
	SawTunLocalAddr  bool         `json:"saw_tun_local_addr"`
	ChildReport      *probeReport `json:"child_report,omitempty"`
	ChildError       string       `json:"child_error,omitempty"`
}

type probeOpts struct {
	targetHost      string
	targetPort      int
	tunIP           string
	forbiddenPID    int
	testTunBind     bool
	testGetAddrEx   bool
	testWSASendMsg  bool
	spawnChild      bool
	spawnChildExe   string
	skipHttp        bool
	retrySeconds    int
	expectPool      string
	outFile         string
}

type probeService struct {
	opts probeOpts
}

func (ps *probeService) Execute(args []string, r <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	const cmdsAccepted = svc.AcceptStop | svc.AcceptShutdown
	changes <- svc.Status{State: svc.StartPending}
	changes <- svc.Status{State: svc.Running, Accepts: cmdsAccepted}

	go func() {
		rep := runProbe(ps.opts)
		out, _ := json.MarshalIndent(rep, "", "  ")
		if strings.TrimSpace(ps.opts.outFile) != "" {
			_ = os.WriteFile(ps.opts.outFile, out, 0644)
		}
	}()

	for c := range r {
		switch c.Cmd {
		case svc.Interrogate:
			changes <- c.CurrentStatus
		case svc.Stop, svc.Shutdown:
			changes <- svc.Status{State: svc.StopPending}
			changes <- svc.Status{State: svc.Stopped}
			return false, 0
		}
	}
	changes <- svc.Status{State: svc.Stopped}
	return false, 0
}

func main() {
	targetHost := flag.String("host", "api.ipify.org", "HTTP target host")
	targetPort := flag.Int("port", 80, "HTTP target port")
	tunIP := flag.String("tun-ip", "10.240.0.2", "TUN IPv4 for explicit bind test")
	forbiddenPID := flag.Int("forbidden-pid", 0, "PID that must NOT appear in TCP/UDP tables")
	testTunBind := flag.Bool("test-tun-bind", false, "explicitly try binding socket to tun-ip and connecting")
	testGetAddrEx := flag.Bool("test-getaddrinfoex", false, "test GetAddrInfoExW resolution")
	testWSASendMsg := flag.Bool("test-wsasendmsg", false, "test QUIC-style UDP WSASendMsg path")
	spawnChild := flag.Bool("spawn-child", false, "spawn child process and capture its report")
	spawnChildExe := flag.String("spawn-child-exe", "", "optional child executable path (defaults to self)")
	skipHttp := flag.Bool("skip-http", false, "skip HTTP connectivity probe")
	retrySeconds := flag.Int("retry-seconds", 0, "retry connectivity and adapter check up to N seconds (for auto-attach)")
	expectPool := flag.String("expect-pool", "pool1", "expected pool mode for retry completion: pool1 or pool2")
	serviceName := flag.String("service-name", "", "run as a Windows service under SCM with this name")
	outFile := flag.String("out-file", "", "optional file path to write JSON report")
	flag.Parse()

	opts := probeOpts{
		targetHost:     *targetHost,
		targetPort:     *targetPort,
		tunIP:          *tunIP,
		forbiddenPID:   *forbiddenPID,
		testTunBind:    *testTunBind,
		testGetAddrEx:  *testGetAddrEx,
		testWSASendMsg: *testWSASendMsg,
		spawnChild:     *spawnChild,
		spawnChildExe:  *spawnChildExe,
		skipHttp:       *skipHttp,
		retrySeconds:   *retrySeconds,
		expectPool:     *expectPool,
		outFile:        *outFile,
	}

	if strings.TrimSpace(*serviceName) != "" {
		if isSvc, err := svc.IsWindowsService(); err == nil && isSvc {
			_ = svc.Run(*serviceName, &probeService{opts: opts})
			return
		}
	}

	rep := runProbe(opts)
	out, _ := json.MarshalIndent(rep, "", "  ")
	if strings.TrimSpace(opts.outFile) != "" {
		_ = os.WriteFile(opts.outFile, out, 0600)
	}
	fmt.Println(string(out))
}

func runProbe(opts probeOpts) probeReport {
	var rep probeReport
	deadline := time.Now().Add(time.Duration(opts.retrySeconds) * time.Second)
	for {
		rep = executeProbeOnce(opts)
		if opts.retrySeconds <= 0 || (attemptCounter >= 2 && time.Now().After(deadline)) {
			break
		}
		if strings.EqualFold(opts.expectPool, "pool2") {
			okConn := opts.skipHttp || rep.HttpOk
			if okConn && !rep.SawTunAdapter && !rep.SawForbiddenPid {
				break
			}
		} else {
			if opts.skipHttp {
				if !rep.SawEthernet {
					break
				}
			} else if rep.HttpOk && !rep.SawEthernet {
				break
			}
		}
		time.Sleep(300 * time.Millisecond)
	}
	return rep
}

var attemptCounter int

func executeProbeOnce(opts probeOpts) probeReport {
	attemptCounter++
	rep := probeReport{
		Mode:     "probe",
		PID:      os.Getpid(),
		Attempts: attemptCounter,
	}

	adapters, err := queryAdapters()
	if err == nil {
		rep.VisibleAdapters = adapters
		for _, a := range adapters {
			low := strings.ToLower(a)
			if strings.Contains(low, "snc-pool1-tun") || strings.Contains(low, "wintun") {
				rep.SawTunAdapter = true
			}
			if strings.Contains(low, "ethernet") {
				rep.SawEthernet = true
			}
		}
	}

	var resolvedIP string
	if !opts.skipHttp {
		ipStr, dnsErr := resolveOneV4(opts.targetHost)
		if dnsErr != nil {
			rep.DnsError = dnsErr.Error()
		} else {
			resolvedIP = ipStr
			rep.DnsResolved = true
			extIP, localIP, httpErr := fetchHTTPBody(opts.targetHost, ipStr, opts.targetPort, "")
			if httpErr != nil {
				rep.HttpError = httpErr.Error()
			} else {
				rep.HttpOk = true
				rep.LocalIP = localIP
				sum := sha256.Sum256([]byte(strings.TrimSpace(extIP)))
				rep.ExternalIPHash = hex.EncodeToString(sum[:])
			}
		}
	}

	if opts.testGetAddrEx {
		if _, gErr := resolveOneV4Ex(opts.targetHost); gErr != nil {
			rep.GetAddrInfoExErr = gErr.Error()
		} else {
			rep.GetAddrInfoExOk = true
		}
	}

	if opts.testWSASendMsg {
		lip, wErr := probeWSASendMsgDNS()
		if wErr != nil {
			rep.WSASendMsgErr = wErr.Error()
		} else {
			rep.WSASendMsgOk = true
			rep.WSASendMsgLocal = lip
		}
	}

	unshieldedAttempt1 := false
	if opts.retrySeconds > 0 && attemptCounter == 1 {
		if strings.EqualFold(opts.expectPool, "pool2") {
			unshieldedAttempt1 = rep.SawTunAdapter
		} else {
			unshieldedAttempt1 = rep.SawEthernet
		}
	}

	if opts.testTunBind && !unshieldedAttempt1 {
		ipStr := resolvedIP
		if ipStr == "" {
			var dnsErr error
			ipStr, dnsErr = resolveOneV4(opts.targetHost)
			if dnsErr != nil {
				ipStr = "1.1.1.1"
			}
		}
		_, _, bErr := fetchHTTPBody(opts.targetHost, ipStr, opts.targetPort, opts.tunIP)
		if bErr != nil {
			rep.BindTunError = bErr.Error()
		} else {
			rep.BindTunAttemptOk = true
		}
	}

	tcpRows, sawForbTcp, sawTunTcp := scanTcpTable(uint32(opts.forbiddenPID), opts.tunIP)
	udpRows, sawForbUdp, sawTunUdp := scanUdpTable(uint32(opts.forbiddenPID), opts.tunIP)
	rep.TcpRowCount = tcpRows
	rep.UdpRowCount = udpRows
	rep.SawForbiddenPid = sawForbTcp || sawForbUdp
	rep.SawTunLocalAddr = sawTunTcp || sawTunUdp

	if opts.spawnChild {
		childExe := strings.TrimSpace(opts.spawnChildExe)
		if childExe == "" {
			childExe, _ = os.Executable()
		}
		childArgs := []string{
			fmt.Sprintf("--host=%s", opts.targetHost),
			fmt.Sprintf("--port=%d", opts.targetPort),
			fmt.Sprintf("--forbidden-pid=%d", opts.forbiddenPID),
		}
		if opts.skipHttp {
			childArgs = append(childArgs, "--skip-http")
		}
		cmd := exec.Command(childExe, childArgs...)
		out, cErr := cmd.CombinedOutput()
		if cErr != nil {
			rep.ChildError = fmt.Sprintf("%v: %s", cErr, string(out))
		} else {
			var child probeReport
			if jErr := json.Unmarshal(out, &child); jErr != nil {
				rep.ChildError = jErr.Error()
			} else {
				rep.ChildReport = &child
			}
		}
	}

	return rep
}

func resolveOneV4(host string) (string, error) {
	if ip := net.ParseIP(host); ip != nil && ip.To4() != nil {
		return ip.To4().String(), nil
	}
	var wsa windows.WSAData
	if err := windows.WSAStartup(0x0202, &wsa); err != nil {
		return "", err
	}
	defer windows.WSACleanup()

	h16, err := windows.UTF16PtrFromString(host)
	if err != nil {
		return "", err
	}
	hints := localAddrinfoW{
		Family:   windows.AF_INET,
		Socktype: windows.SOCK_STREAM,
		Protocol: windows.IPPROTO_TCP,
	}
	var res *localAddrinfoW
	r1, _, err := procGetAddrInfoW.Call(
		uintptr(unsafe.Pointer(h16)),
		0,
		uintptr(unsafe.Pointer(&hints)),
		uintptr(unsafe.Pointer(&res)),
	)
	if r1 != 0 {
		return "", fmt.Errorf("GetAddrInfoW failed: %d (%v)", r1, err)
	}
	defer procFreeAddrInfoW.Call(uintptr(unsafe.Pointer(res)))

	for cur := res; cur != nil; cur = cur.Next {
		if cur.Family == windows.AF_INET && cur.Addr != nil {
			raw := cur.Addr
			return net.IPv4(raw.Addr[0], raw.Addr[1], raw.Addr[2], raw.Addr[3]).String(), nil
		}
	}
	return "", fmt.Errorf("no IPv4 address resolved")
}

func resolveOneV4Ex(host string) (string, error) {
	if ip := net.ParseIP(host); ip != nil && ip.To4() != nil {
		return ip.To4().String(), nil
	}
	var wsa windows.WSAData
	if err := windows.WSAStartup(0x0202, &wsa); err != nil {
		return "", err
	}
	defer windows.WSACleanup()

	h16, err := windows.UTF16PtrFromString(host)
	if err != nil {
		return "", err
	}
	hints := localAddrinfoExW{
		Family:   windows.AF_INET,
		Socktype: windows.SOCK_STREAM,
		Protocol: windows.IPPROTO_TCP,
	}
	var res *localAddrinfoExW
	r1, _, err := procGetAddrInfoExW.Call(
		uintptr(unsafe.Pointer(h16)),
		0,
		0, /* NS_ALL */
		0,
		uintptr(unsafe.Pointer(&hints)),
		uintptr(unsafe.Pointer(&res)),
		0,
		0,
		0,
		0,
	)
	if r1 != 0 {
		return "", fmt.Errorf("GetAddrInfoExW failed: %d (%v)", r1, err)
	}
	defer procFreeAddrInfoExW.Call(uintptr(unsafe.Pointer(res)))

	for cur := res; cur != nil; cur = cur.Next {
		if cur.Family == windows.AF_INET && cur.Addr != nil {
			raw := cur.Addr
			return net.IPv4(raw.Addr[0], raw.Addr[1], raw.Addr[2], raw.Addr[3]).String(), nil
		}
	}
	return "", fmt.Errorf("GetAddrInfoExW returned no IPv4 address")
}

func probeWSASendMsgDNS() (string, error) {
	var wsa windows.WSAData
	if err := windows.WSAStartup(0x0202, &wsa); err != nil {
		return "", err
	}
	defer windows.WSACleanup()

	s, err := windows.Socket(windows.AF_INET, windows.SOCK_DGRAM, windows.IPPROTO_UDP)
	if err != nil {
		return "", err
	}
	defer windows.Closesocket(s)

	_ = windows.SetsockoptInt(s, windows.SOL_SOCKET, 0x1006, 4000)

	var fnPtr uintptr
	var bytesRet uint32
	g := wsaidWSASendMsg
	if err := windows.WSAIoctl(
		s,
		windows.SIO_GET_EXTENSION_FUNCTION_POINTER,
		(*byte)(unsafe.Pointer(&g)),
		uint32(unsafe.Sizeof(g)),
		(*byte)(unsafe.Pointer(&fnPtr)),
		uint32(unsafe.Sizeof(fnPtr)),
		&bytesRet,
		nil,
		0,
	); err != nil || fnPtr == 0 {
		return "", fmt.Errorf("WSAIoctl(WSASendMsg) failed: %v", err)
	}

	// Minimal RFC-1035 A query for example.com -> 1.1.1.1:53
	pkt := []byte{
		0x42, 0x42, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0,
		0x00, 0x01, 0x00, 0x01,
	}
	var dst syscall.RawSockaddrInet4
	dst.Family = windows.AF_INET
	dst.Port = 0x3500 // htons(53)
	dst.Addr = [4]byte{1, 1, 1, 1}

	wbuf := windows.WSABuf{Len: uint32(len(pkt)), Buf: &pkt[0]}
	msg := wsaMsg{
		Name:          uintptr(unsafe.Pointer(&dst)),
		Namelen:       int32(unsafe.Sizeof(dst)),
		LpBuffers:     &wbuf,
		DwBufferCount: 1,
	}

	var sent uint32
	r1, _, callErr := syscall.SyscallN(fnPtr, uintptr(s), uintptr(unsafe.Pointer(&msg)), 0, uintptr(unsafe.Pointer(&sent)), 0, 0)
	if r1 != 0 {
		return "", fmt.Errorf("WSASendMsg failed: %v", callErr)
	}

	var localIP string
	if lsock, gErr := windows.Getsockname(s); gErr == nil {
		if sa4, ok := lsock.(*windows.SockaddrInet4); ok {
			localIP = net.IPv4(sa4.Addr[0], sa4.Addr[1], sa4.Addr[2], sa4.Addr[3]).String()
		}
	}

	resp := make([]byte, 512)
	var recvd uint32
	var flags uint32
	rbuf := windows.WSABuf{Len: uint32(len(resp)), Buf: &resp[0]}
	if err := windows.WSARecv(s, &rbuf, 1, &recvd, &flags, nil, nil); err != nil || recvd < 12 {
		return localIP, fmt.Errorf("WSARecv after WSASendMsg failed: %v (bytes=%d)", err, recvd)
	}
	return localIP, nil
}

func fetchHTTPBody(host, ipStr string, port int, bindLocalIP string) (string, string, error) {
	var wsa windows.WSAData
	if err := windows.WSAStartup(0x0202, &wsa); err != nil {
		return "", "", err
	}
	defer windows.WSACleanup()

	s, err := windows.Socket(windows.AF_INET, windows.SOCK_STREAM, windows.IPPROTO_TCP)
	if err != nil {
		return "", "", err
	}
	defer windows.Closesocket(s)

	timeoutMs := int32(3000)
	_ = windows.SetsockoptInt(s, windows.SOL_SOCKET, 0x1006 /* SO_RCVTIMEO */, int(timeoutMs))
	_ = windows.SetsockoptInt(s, windows.SOL_SOCKET, 0x1005 /* SO_SNDTIMEO */, int(timeoutMs))

	if bindLocalIP != "" {
		bIP := net.ParseIP(bindLocalIP).To4()
		if bIP == nil {
			return "", "", fmt.Errorf("invalid bind IP")
		}
		saBind := &windows.SockaddrInet4{Port: 0}
		copy(saBind.Addr[:], bIP)
		if err := windows.Bind(s, saBind); err != nil {
			return "", "", fmt.Errorf("bind(%s): %w", bindLocalIP, err)
		}
	}

	rIP := net.ParseIP(ipStr).To4()
	if rIP == nil {
		return "", "", fmt.Errorf("invalid target IP")
	}
	sa := &windows.SockaddrInet4{Port: port}
	copy(sa.Addr[:], rIP)
	if err := windows.Connect(s, sa); err != nil {
		return "", "", fmt.Errorf("connect: %w", err)
	}

	var localIP string
	if lsock, gErr := windows.Getsockname(s); gErr == nil {
		if sa4, ok := lsock.(*windows.SockaddrInet4); ok {
			localIP = net.IPv4(sa4.Addr[0], sa4.Addr[1], sa4.Addr[2], sa4.Addr[3]).String()
		}
	}

	req := fmt.Sprintf("GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\nUser-Agent: snc-probe\r\n\r\n", host)
	var sent uint32
	buf := windows.WSABuf{Len: uint32(len(req)), Buf: &[]byte(req)[0]}
	if err := windows.WSASend(s, &buf, 1, &sent, 0, nil, nil); err != nil {
		return "", localIP, fmt.Errorf("send: %w", err)
	}

	var resp bytes.Buffer
	tmp := make([]byte, 2048)
	for {
		var recvd uint32
		var flags uint32
		rbuf := windows.WSABuf{Len: uint32(len(tmp)), Buf: &tmp[0]}
		err := windows.WSARecv(s, &rbuf, 1, &recvd, &flags, nil, nil)
		if err != nil || recvd == 0 {
			break
		}
		resp.Write(tmp[:recvd])
		if resp.Len() > 16384 {
			break
		}
	}

	raw := resp.Bytes()
	idx := bytes.Index(raw, []byte("\r\n\r\n"))
	if idx < 0 {
		return "", localIP, fmt.Errorf("incomplete HTTP response (%d bytes)", len(raw))
	}
	statusLine, _, _ := bufio.NewReader(bytes.NewReader(raw[:idx])).ReadLine()
	if !bytes.Contains(statusLine, []byte("200")) {
		return "", localIP, fmt.Errorf("HTTP status %q", string(statusLine))
	}
	return strings.TrimSpace(string(raw[idx+4:])), localIP, nil
}

type ipAdapterAddressesHeader struct {
	Length                uint32
	IfIndex               uint32
	Next                  *ipAdapterAddressesHeader
	AdapterName           *byte
	FirstUnicastAddress   uintptr
	FirstAnycastAddress   uintptr
	FirstMulticastAddress uintptr
	FirstDnsServerAddress uintptr
	DnsSuffix             *uint16
	Description           *uint16
	FriendlyName          *uint16
}

func queryAdapters() ([]string, error) {
	var size uint32 = 32768
	buf := make([]byte, size)
	r1, _, _ := procGetAdaptersAddresses.Call(
		uintptr(windows.AF_UNSPEC),
		0,
		0,
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&size)),
	)
	if r1 == 111 { // ERROR_BUFFER_OVERFLOW
		buf = make([]byte, size)
		r1, _, _ = procGetAdaptersAddresses.Call(
			uintptr(windows.AF_UNSPEC),
			0,
			0,
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&size)),
		)
	}
	if r1 != 0 {
		return nil, fmt.Errorf("GetAdaptersAddresses=%d", r1)
	}
	var names []string
	for aa := (*ipAdapterAddressesHeader)(unsafe.Pointer(&buf[0])); aa != nil; aa = aa.Next {
		friendly := windows.UTF16PtrToString(aa.FriendlyName)
		desc := windows.UTF16PtrToString(aa.Description)
		names = append(names, fmt.Sprintf("%s (%s, if=%d)", friendly, desc, aa.IfIndex))
	}
	return names, nil
}

type mibTcpRowOwnerPid struct {
	State      uint32
	LocalAddr  uint32
	LocalPort  uint32
	RemoteAddr uint32
	RemotePort uint32
	OwningPid  uint32
}

type mibUdpRowOwnerPid struct {
	LocalAddr uint32
	LocalPort uint32
	OwningPid uint32
}

func ipToU32LE(s string) uint32 {
	ip := net.ParseIP(s).To4()
	if ip == nil {
		return 0
	}
	return uint32(ip[0]) | uint32(ip[1])<<8 | uint32(ip[2])<<16 | uint32(ip[3])<<24
}

func scanTcpTable(forbPid uint32, tunIP string) (int, bool, bool) {
	var size uint32
	_, _, _ = procGetExtendedTcpTable.Call(0, uintptr(unsafe.Pointer(&size)), 1, windows.AF_INET, 5 /* TCP_TABLE_OWNER_PID_ALL */, 0)
	if size == 0 {
		return 0, false, false
	}
	buf := make([]byte, size)
	r1, _, _ := procGetExtendedTcpTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 1, windows.AF_INET, 5, 0)
	if r1 != 0 {
		return 0, false, false
	}
	count := int(*(*uint32)(unsafe.Pointer(&buf[0])))
	tunU32 := ipToU32LE(tunIP)
	var sawForb, sawTun bool
	base := unsafe.Add(unsafe.Pointer(&buf[0]), 4)
	for i := 0; i < count; i++ {
		row := (*mibTcpRowOwnerPid)(unsafe.Add(base, i*int(unsafe.Sizeof(mibTcpRowOwnerPid{}))))
		if forbPid != 0 && row.OwningPid == forbPid {
			sawForb = true
		}
		if tunU32 != 0 && row.LocalAddr == tunU32 {
			sawTun = true
		}
	}
	return count, sawForb, sawTun
}

func scanUdpTable(forbPid uint32, tunIP string) (int, bool, bool) {
	var size uint32
	_, _, _ = procGetExtendedUdpTable.Call(0, uintptr(unsafe.Pointer(&size)), 1, windows.AF_INET, 1 /* UDP_TABLE_OWNER_PID */, 0)
	if size == 0 {
		return 0, false, false
	}
	buf := make([]byte, size)
	r1, _, _ := procGetExtendedUdpTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 1, windows.AF_INET, 1, 0)
	if r1 != 0 {
		return 0, false, false
	}
	count := int(*(*uint32)(unsafe.Pointer(&buf[0])))
	tunU32 := ipToU32LE(tunIP)
	var sawForb, sawTun bool
	base := unsafe.Add(unsafe.Pointer(&buf[0]), 4)
	for i := 0; i < count; i++ {
		row := (*mibUdpRowOwnerPid)(unsafe.Add(base, i*int(unsafe.Sizeof(mibUdpRowOwnerPid{}))))
		if forbPid != 0 && row.OwningPid == forbPid {
			sawForb = true
		}
		if tunU32 != 0 && row.LocalAddr == tunU32 {
			sawTun = true
		}
	}
	return count, sawForb, sawTun
}
