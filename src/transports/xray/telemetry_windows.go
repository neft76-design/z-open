//go:build windows

package xray

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	// DefaultEphemeralLimit matches Windows Vista+ dynamic port range (49152..65535).
	DefaultEphemeralLimit = 16384
	ephemeralPortStart    = 49152
	ipUnicastIfOpt        = 31
)

var (
	procGetIfEntry2 = iphlpapi.NewProc("GetIfEntry2")
	procGetTcpTable = iphlpapi.NewProc("GetTcpTable")
	procGetUdpTable = iphlpapi.NewProc("GetUdpTable")
)

// MibIfRow2 matches Windows amd64 MIB_IF_ROW2 (netioapi.h, 1352 bytes):
// InOctets at offset 1208, OutOctets at offset 1280.
type MibIfRow2 struct {
	InterfaceLuid               uint64
	InterfaceIndex              uint32
	InterfaceGuid               [16]byte
	Alias                       [257]uint16
	Description                 [257]uint16
	PhysicalAddressLength       uint32
	PhysicalAddress             [32]byte
	PermanentPhysicalAddress    [32]byte
	Mtu                         uint32
	Type                        uint32
	TunnelType                  int32
	MediaType                   int32
	PhysicalMediumType          int32
	AccessType                  int32
	DirectionType               int32
	InterfaceAndOperStatusFlags uint32
	OperStatus                  int32
	AdminStatus                 int32
	MediaConnectState           int32
	NetworkGuid                 [16]byte
	ConnectionType              int32
	_                           uint32
	TransmitLinkSpeed           uint64
	ReceiveLinkSpeed            uint64
	InOctets                    uint64
	InUcastPkts                 uint64
	InNUcastPkts                uint64
	InDiscards                  uint64
	InErrors                    uint64
	InUnknownProtos             uint64
	InUcastOctets               uint64
	InMulticastOctets           uint64
	InBroadcastOctets           uint64
	OutOctets                   uint64
	OutUcastPkts                uint64
	OutNUcastPkts               uint64
	OutDiscards                 uint64
	OutErrors                   uint64
	OutUcastOctets              uint64
	OutMulticastOctets          uint64
	OutBroadcastOctets          uint64
	OutQLen                     uint64
}

// QueryInterfaceOctets calls GetIfEntry2 on MIB_IF_ROW2 and returns outbound/inbound byte counts.
func QueryInterfaceOctets(luid uint64) (tx uint64, rx uint64) {
	if luid == 0 {
		return 0, 0
	}
	var row MibIfRow2
	row.InterfaceLuid = luid
	r1, _, _ := procGetIfEntry2.Call(uintptr(unsafe.Pointer(&row)))
	if r1 != 0 {
		return 0, 0
	}
	return row.OutOctets, row.InOctets
}

type mibTcpRow struct {
	State      uint32
	LocalAddr  uint32
	LocalPort  uint32
	RemoteAddr uint32
	RemotePort uint32
}

type mibUdpRow struct {
	LocalAddr uint32
	LocalPort uint32
}

func portFromWinsockDWORD(nbo uint32) uint16 {
	// Winsock stores 16-bit network-byte-order port in low 16 bits of DWORD.
	return uint16((nbo&0xFF)<<8) | uint16((nbo>>8)&0xFF)
}

// CountEphemeralPorts counts currently allocated TCP and UDP sockets in the Windows
// dynamic port range (>= 49152) via GetTcpTable / GetUdpTable without spawning external tools.
func CountEphemeralPorts() (tcpUsed int, udpUsed int) {
	// 1. TCP table
	var size uint32
	_, _, _ = procGetTcpTable.Call(0, uintptr(unsafe.Pointer(&size)), 0)
	if size >= 4 {
		buf := make([]byte, size)
		r1, _, _ := procGetTcpTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0)
		if r1 == 0 && len(buf) >= 4 {
			n := binary.LittleEndian.Uint32(buf[0:4])
			rowSz := int(unsafe.Sizeof(mibTcpRow{}))
			for i := uint32(0); i < n; i++ {
				off := 4 + int(i)*rowSz
				if off+rowSz > len(buf) {
					break
				}
				row := (*mibTcpRow)(unsafe.Pointer(&buf[off]))
				// State 2 == MIB_TCP_STATE_LISTEN
				if row.State != 2 && portFromWinsockDWORD(row.LocalPort) >= ephemeralPortStart {
					tcpUsed++
				}
			}
		}
	}

	// 2. UDP table
	size = 0
	_, _, _ = procGetUdpTable.Call(0, uintptr(unsafe.Pointer(&size)), 0)
	if size >= 4 {
		buf := make([]byte, size)
		r1, _, _ := procGetUdpTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0)
		if r1 == 0 && len(buf) >= 4 {
			n := binary.LittleEndian.Uint32(buf[0:4])
			rowSz := int(unsafe.Sizeof(mibUdpRow{}))
			for i := uint32(0); i < n; i++ {
				off := 4 + int(i)*rowSz
				if off+rowSz > len(buf) {
					break
				}
				row := (*mibUdpRow)(unsafe.Pointer(&buf[off]))
				if portFromWinsockDWORD(row.LocalPort) >= ephemeralPortStart {
					udpUsed++
				}
			}
		}
	}
	return tcpUsed, udpUsed
}

// BuildDNSQueryA constructs a minimal RFC-1035 A-record DNS query packet.
func BuildDNSQueryA(domain string) ([]byte, uint16, error) {
	trimmed := strings.TrimSuffix(strings.TrimSpace(domain), ".")
	if trimmed == "" {
		return nil, 0, errors.New("empty domain")
	}
	var idBuf [2]byte
	_, _ = rand.Read(idBuf[:])
	txid := binary.BigEndian.Uint16(idBuf[:])

	pkt := make([]byte, 12, 128)
	binary.BigEndian.PutUint16(pkt[0:2], txid)
	pkt[2] = 0x01 // RD=1
	binary.BigEndian.PutUint16(pkt[4:6], 1)

	for _, lbl := range strings.Split(trimmed, ".") {
		if lbl == "" || len(lbl) > 63 {
			return nil, 0, fmt.Errorf("invalid DNS label in %q", domain)
		}
		pkt = append(pkt, byte(len(lbl)))
		pkt = append(pkt, []byte(lbl)...)
	}
	pkt = append(pkt, 0x00)       // root
	pkt = append(pkt, 0x00, 0x01) // QTYPE=A
	pkt = append(pkt, 0x00, 0x01) // QCLASS=IN
	return pkt, txid, nil
}

func isValidDNSResponse(resp []byte, expectedTxID uint16) bool {
	if len(resp) < 12 {
		return false
	}
	if binary.BigEndian.Uint16(resp[0:2]) != expectedTxID {
		return false
	}
	// QR bit must be 1 (response), RCODE in low 4 bits must be 0 (NOERROR) or 3 (NXDOMAIN).
	if resp[2]&0x80 == 0 {
		return false
	}
	rcode := resp[3] & 0x0F
	return rcode == 0 || rcode == 3
}

func bindSocketControl(bindIfIndex int) func(network, address string, c syscall.RawConn) error {
	if bindIfIndex <= 0 {
		return nil
	}
	return func(network, address string, c syscall.RawConn) error {
		var sockErr error
		if err := c.Control(func(fd uintptr) {
			var ifNet [4]byte
			binary.BigEndian.PutUint32(ifNet[:], uint32(bindIfIndex))
			sockErr = windows.Setsockopt(windows.Handle(fd), windows.IPPROTO_IP, ipUnicastIfOpt, &ifNet[0], 4)
		}); err != nil {
			return err
		}
		return sockErr
	}
}

// ProbeUDPDNS sends one lightweight DNS A query over UDP pinned to bindIfIndex/bindLocalIP
// and returns round-trip latency in milliseconds if a valid DNS response arrives.
func ProbeUDPDNS(domain, dnsServerIP string, timeout time.Duration, bindIfIndex int, bindLocalIP string) (int, error) {
	return ProbeUDPDNSContext(context.Background(), domain, dnsServerIP, timeout, bindIfIndex, bindLocalIP)
}

// ProbeUDPDNSContext sends one lightweight DNS A query over UDP pinned to bindIfIndex/bindLocalIP
// and respects ctx cancellation while dialing and awaiting the reply.
func ProbeUDPDNSContext(ctx context.Context, domain, dnsServerIP string, timeout time.Duration, bindIfIndex int, bindLocalIP string) (int, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if timeout <= 0 {
		timeout = 2500 * time.Millisecond
	}
	pkt, txid, err := BuildDNSQueryA(domain)
	if err != nil {
		return 0, err
	}
	var laddr net.Addr
	if ip := net.ParseIP(strings.TrimSpace(bindLocalIP)); ip != nil && ip.To4() != nil {
		laddr = &net.UDPAddr{IP: ip.To4(), Port: 0}
	}
	d := net.Dialer{
		Timeout:   timeout,
		LocalAddr: laddr,
		Control:   bindSocketControl(bindIfIndex),
	}
	start := time.Now()
	conn, err := d.DialContext(ctx, "udp4", net.JoinHostPort(strings.TrimSpace(dnsServerIP), "53"))
	if err != nil {
		return 0, err
	}
	done := make(chan struct{})
	defer close(done)
	if ctx.Done() != nil {
		go func() {
			select {
			case <-ctx.Done():
				_ = conn.Close()
			case <-done:
			}
		}()
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	if _, err := conn.Write(pkt); err != nil {
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		return 0, err
	}
	var resp [512]byte
	n, err := conn.Read(resp[:])
	if err != nil {
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		return 0, err
	}
	if !isValidDNSResponse(resp[:n], txid) {
		return 0, errors.New("invalid DNS response")
	}
	ms := int(time.Since(start).Milliseconds())
	if ms < 1 {
		ms = 1
	}
	return ms, nil
}

// ProbeTCPConnect performs a fast TCP dial to addr (e.g. "1.1.1.1:443") pinned to bindIfIndex/bindLocalIP.
func ProbeTCPConnect(addr string, timeout time.Duration, bindIfIndex int, bindLocalIP string) (int, error) {
	return ProbeTCPConnectContext(context.Background(), addr, timeout, bindIfIndex, bindLocalIP)
}

// ProbeTCPConnectContext performs a fast TCP dial to addr pinned to bindIfIndex/bindLocalIP
// and respects ctx cancellation.
func ProbeTCPConnectContext(ctx context.Context, addr string, timeout time.Duration, bindIfIndex int, bindLocalIP string) (int, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if timeout <= 0 {
		timeout = 2500 * time.Millisecond
	}
	var laddr net.Addr
	if ip := net.ParseIP(strings.TrimSpace(bindLocalIP)); ip != nil && ip.To4() != nil {
		laddr = &net.TCPAddr{IP: ip.To4(), Port: 0}
	}
	d := net.Dialer{
		Timeout:   timeout,
		LocalAddr: laddr,
		Control:   bindSocketControl(bindIfIndex),
	}
	start := time.Now()
	conn, err := d.DialContext(ctx, "tcp4", addr)
	if err != nil {
		return 0, err
	}
	_ = conn.Close()
	ms := int(time.Since(start).Milliseconds())
	if ms < 1 {
		ms = 1
	}
	return ms, nil
}
