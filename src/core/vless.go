package core

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// VLESSXHTTPConfig holds validated parameters for a VLESS + XHTTP + TLS outbound.
// String() and RedactedString() must never expose UUID or query secrets.
type VLESSXHTTPConfig struct {
	UUID          string
	Address       string
	Port          uint16
	ServerName    string
	Host          string
	Path          string
	Mode          string
	ALPN          []string
	Fingerprint   string
	AllowInsecure bool
	Extra         string
	Remark        string
}

// AmneziaWGParams holds AmneziaWG 1.0 & 2.0 packet obfuscation parameters.
type AmneziaWGParams struct {
	Jc    int    `json:"jc,omitempty"`
	Jmin  int    `json:"jmin,omitempty"`
	Jmax  int    `json:"jmax,omitempty"`
	S1    int    `json:"s1,omitempty"`
	S2    int    `json:"s2,omitempty"`
	S3    int    `json:"s3,omitempty"`
	S4    int    `json:"s4,omitempty"`
	H1    string `json:"h1,omitempty"`
	H2    string `json:"h2,omitempty"`
	H3    string `json:"h3,omitempty"`
	H4    string `json:"h4,omitempty"`
	I1    string `json:"i1,omitempty"`
	I2    string `json:"i2,omitempty"`
	I3    string `json:"i3,omitempty"`
	I4    string `json:"i4,omitempty"`
	I5    string `json:"i5,omitempty"`
	J1    string `json:"j1,omitempty"`
	J2    string `json:"j2,omitempty"`
	J3    string `json:"j3,omitempty"`
	Itime int    `json:"itime,omitempty"`
}

// VPNOutboundConfig unifies supported VPN & proxy protocols across Xray-core and sing-box.
type VPNOutboundConfig struct {
	Protocol      string // vless|vmess|trojan|shadowsocks|hysteria2|tuic|wireguard|amneziawg|socks|http
	Transport     string // xhttp|tcp|ws|grpc|httpupgrade|quic|udp
	Security      string // tls|reality|none|noise|wg
	Credential    string // VLESS/VMess/TUIC UUID, password, or private key placeholder
	Username      string // SOCKS5/HTTP optional username
	Method        string // Shadowsocks cipher / VMess security cipher
	Flow          string // Optional VLESS flow (e.g. xtls-rprx-vision)
	AlterID       int    // VMess alterId
	Address       string
	Port          uint16
	ServerName    string
	Host          string
	Path          string
	ServiceName   string
	Mode          string
	ALPN          []string
	Fingerprint   string
	AllowInsecure bool
	PublicKey     string // Reality pbk or WireGuard peer public key
	ShortID       string // Reality sid
	Extra         string
	Remark        string

	// Hysteria2 / TUIC options
	ObfsType          string
	ObfsPassword      string
	UpMbps            int
	DownMbps          int
	CongestionControl string
	UDPRelayMode      string

	// WireGuard / AmneziaWG options
	WGPrivateKey   string
	WGPublicKey    string
	WGPresharedKey string
	WGAddresses    []string
	WGAllowedIPs   []string
	WGReserved     []int
	WGMTU          int
	Amnezia        *AmneziaWGParams
}

// ToVPNOutbound converts legacy VLESSXHTTPConfig into unified VPNOutboundConfig.
func (c *VLESSXHTTPConfig) ToVPNOutbound() *VPNOutboundConfig {
	if c == nil {
		return nil
	}
	return &VPNOutboundConfig{
		Protocol:      "vless",
		Transport:     "xhttp",
		Security:      "tls",
		Credential:    c.UUID,
		Address:       c.Address,
		Port:          c.Port,
		ServerName:    c.ServerName,
		Host:          c.Host,
		Path:          c.Path,
		Mode:          c.Mode,
		ALPN:          append([]string(nil), c.ALPN...),
		Fingerprint:   c.Fingerprint,
		AllowInsecure: c.AllowInsecure,
		Extra:         c.Extra,
		Remark:        c.Remark,
	}
}

// RedactedString returns a safe summary without UUID, passwords, keys, host, SNI, or paths.
func (c *VPNOutboundConfig) RedactedString() string {
	if c == nil {
		return "<nil>"
	}
	return fmt.Sprintf("%s+%s+%s://[redacted]:%d", c.Protocol, c.Transport, c.Security, c.Port)
}

func (c *VPNOutboundConfig) String() string {
	return c.RedactedString()
}

// ParseVPNURI parses supported VPN/proxy URIs or WireGuard/AmneziaWG INI configs without logging secrets.
func ParseVPNURI(raw string) (*VPNOutboundConfig, error) {
	trimmed := strings.TrimSpace(strings.TrimPrefix(raw, "\uFEFF"))
	if trimmed == "" {
		return nil, errors.New("empty VPN URI")
	}
	if looksLikeWireGuardConf(trimmed) {
		return ParseWireGuardConf(trimmed)
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, errors.New("invalid VPN URI syntax")
	}
	switch strings.ToLower(u.Scheme) {
	case "vless":
		return parseVLESSAny(u)
	case "vmess":
		return parseVMessURI(trimmed)
	case "trojan":
		return parseTrojanURI(u)
	case "ss":
		return parseShadowsocksURI(u)
	case "hy2", "hysteria2":
		return parseHysteria2URI(u)
	case "tuic":
		return parseTuicURI(u)
	case "wg", "wireguard":
		return parseWireGuardURI(u, false)
	case "awg", "amneziawg":
		return parseWireGuardURI(u, true)
	case "socks", "socks5":
		return parseSocksOrHTTPURI(u, "socks")
	case "http", "https":
		return parseSocksOrHTTPURI(u, "http")
	default:
		return nil, fmt.Errorf("unsupported VPN URI scheme %q", u.Scheme)
	}
}

func parseVLESSAny(u *url.URL) (*VPNOutboundConfig, error) {
	if u.User == nil || strings.TrimSpace(u.User.Username()) == "" {
		return nil, errors.New("missing VLESS UUID")
	}
	uuid := strings.TrimSpace(u.User.Username())
	if !isLikelyUUID(uuid) {
		return nil, errors.New("invalid VLESS UUID format")
	}
	host, portNum, err := parseHostPort(u)
	if err != nil {
		return nil, err
	}
	q := u.Query()
	enc := strings.ToLower(strings.TrimSpace(q.Get("encryption")))
	if enc != "" && enc != "none" {
		return nil, fmt.Errorf("unsupported VLESS encryption %q", enc)
	}
	netType := strings.ToLower(strings.TrimSpace(q.Get("type")))
	if netType == "splithttp" {
		netType = "xhttp"
	}
	if netType == "raw" || netType == "" {
		netType = "tcp"
	}
	if netType != "xhttp" && netType != "tcp" && netType != "ws" && netType != "grpc" && netType != "httpupgrade" {
		return nil, fmt.Errorf("unsupported VLESS transport type %q", netType)
	}
	sec := strings.ToLower(strings.TrimSpace(q.Get("security")))
	if sec == "" {
		sec = "tls"
	}
	if sec != "tls" && sec != "reality" && sec != "none" {
		return nil, fmt.Errorf("unsupported VLESS security %q", sec)
	}
	if netType == "xhttp" && sec == "tls" {
		mode := strings.ToLower(strings.TrimSpace(q.Get("mode")))
		if !allowedXHTTPModes[mode] {
			return nil, fmt.Errorf("unsupported xhttp mode %q", mode)
		}
	}

	sni := strings.TrimSpace(q.Get("sni"))
	if sni == "" {
		sni = host
	}
	httpHost := strings.TrimSpace(q.Get("host"))
	if httpHost == "" {
		httpHost = sni
	}
	path := strings.TrimSpace(q.Get("path"))
	if path == "" {
		path = "/"
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	mode := strings.ToLower(strings.TrimSpace(q.Get("mode")))
	if mode == "" {
		mode = "auto"
	}
	pbk := strings.TrimSpace(q.Get("pbk"))
	if sec == "reality" && pbk == "" {
		return nil, errors.New("missing Reality public key (pbk)")
	}

	return &VPNOutboundConfig{
		Protocol:      "vless",
		Transport:     netType,
		Security:      sec,
		Credential:    uuid,
		Flow:          strings.TrimSpace(q.Get("flow")),
		Address:       host,
		Port:          portNum,
		ServerName:    sni,
		Host:          httpHost,
		Path:          path,
		ServiceName:   strings.TrimSpace(q.Get("serviceName")),
		Mode:          mode,
		ALPN:          parseALPNList(q.Get("alpn")),
		Fingerprint:   strings.TrimSpace(q.Get("fp")),
		AllowInsecure: parseBoolFlag(q.Get("allowInsecure")),
		PublicKey:     pbk,
		ShortID:       strings.TrimSpace(q.Get("sid")),
		Extra:         strings.TrimSpace(q.Get("extra")),
		Remark:        strings.TrimSpace(u.Fragment),
	}, nil
}

func parseTrojanURI(u *url.URL) (*VPNOutboundConfig, error) {
	if u.User == nil || strings.TrimSpace(u.User.Username()) == "" {
		return nil, errors.New("missing Trojan password")
	}
	host, portNum, err := parseHostPort(u)
	if err != nil {
		return nil, err
	}
	q := u.Query()
	sec := strings.ToLower(strings.TrimSpace(q.Get("security")))
	if sec == "" {
		sec = "tls"
	}
	if sec != "tls" {
		return nil, fmt.Errorf("unsupported Trojan security %q", sec)
	}
	sni := strings.TrimSpace(q.Get("sni"))
	if sni == "" {
		sni = host
	}
	netType := strings.ToLower(strings.TrimSpace(q.Get("type")))
	if netType == "" {
		netType = "tcp"
	}
	if netType != "tcp" && netType != "ws" && netType != "grpc" {
		return nil, fmt.Errorf("unsupported Trojan transport %q", netType)
	}
	return &VPNOutboundConfig{
		Protocol:      "trojan",
		Transport:     netType,
		Security:      sec,
		Credential:    u.User.Username(),
		Address:       host,
		Port:          portNum,
		ServerName:    sni,
		Host:          strings.TrimSpace(q.Get("host")),
		Path:          strings.TrimSpace(q.Get("path")),
		ServiceName:   strings.TrimSpace(q.Get("serviceName")),
		ALPN:          parseALPNList(q.Get("alpn")),
		Fingerprint:   strings.TrimSpace(q.Get("fp")),
		AllowInsecure: parseBoolFlag(q.Get("allowInsecure")),
		Remark:        strings.TrimSpace(u.Fragment),
	}, nil
}

func parseShadowsocksURI(u *url.URL) (*VPNOutboundConfig, error) {
	host, portNum, err := parseHostPort(u)
	if err != nil {
		return nil, err
	}
	if u.User == nil {
		return nil, errors.New("missing Shadowsocks user info")
	}
	var method, password string
	if pw, hasPw := u.User.Password(); hasPw {
		method = u.User.Username()
		password = pw
	} else {
		rawCred := strings.TrimSpace(u.User.Username())
		dec, err := decodeBase64Any(rawCred)
		if err != nil {
			return nil, errors.New("invalid Shadowsocks base64 userinfo")
		}
		parts := strings.SplitN(string(dec), ":", 2)
		if len(parts) != 2 {
			return nil, errors.New("invalid Shadowsocks method:password payload")
		}
		method = strings.TrimSpace(parts[0])
		password = parts[1]
	}
	if method == "" || password == "" {
		return nil, errors.New("empty Shadowsocks cipher or password")
	}
	return &VPNOutboundConfig{
		Protocol:   "shadowsocks",
		Transport:  "tcp",
		Security:   "none",
		Method:     method,
		Credential: password,
		Address:    host,
		Port:       portNum,
		Remark:     strings.TrimSpace(u.Fragment),
	}, nil
}

func decodeBase64Any(s string) ([]byte, error) {
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(s); err == nil {
			return b, nil
		}
	}
	return nil, errors.New("base64 decode failed")
}

func parseHostPort(u *url.URL) (string, uint16, error) {
	host := strings.TrimSpace(u.Hostname())
	if host == "" {
		return "", 0, errors.New("missing server address")
	}
	portStr := u.Port()
	if portStr == "" {
		return "", 0, errors.New("missing server port")
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum < 1 || portNum > 65535 {
		return "", 0, fmt.Errorf("invalid server port %q", portStr)
	}
	return host, uint16(portNum), nil
}

func parseALPNList(raw string) []string {
	var alpn []string
	if trimmed := strings.TrimSpace(raw); trimmed != "" {
		for _, item := range strings.Split(trimmed, ",") {
			if p := strings.TrimSpace(item); p != "" {
				alpn = append(alpn, p)
			}
		}
	}
	return alpn
}

func parseBoolFlag(raw string) bool {
	s := strings.TrimSpace(raw)
	return s == "1" || strings.EqualFold(s, "true")
}

var allowedXHTTPModes = map[string]bool{
	"":           true,
	"auto":       true,
	"packet-up":  true,
	"stream-up":  true,
	"stream-one": true,
}

// ParseVLESSURI parses and strictly validates a vless:// URI configured for XHTTP + TLS.
func ParseVLESSURI(raw string) (*VLESSXHTTPConfig, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, errors.New("empty VLESS URI")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, errors.New("invalid VLESS URI syntax")
	}
	if !strings.EqualFold(u.Scheme, "vless") {
		return nil, fmt.Errorf("unsupported URI scheme %q: expected vless", u.Scheme)
	}
	if u.User == nil || strings.TrimSpace(u.User.Username()) == "" {
		return nil, errors.New("missing VLESS UUID")
	}
	uuid := strings.TrimSpace(u.User.Username())
	if !isLikelyUUID(uuid) {
		return nil, errors.New("invalid VLESS UUID format")
	}

	host := strings.TrimSpace(u.Hostname())
	if host == "" {
		return nil, errors.New("missing server address")
	}
	portStr := u.Port()
	if portStr == "" {
		return nil, errors.New("missing server port")
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum < 1 || portNum > 65535 {
		return nil, fmt.Errorf("invalid server port %q", portStr)
	}

	q := u.Query()
	networkType := strings.ToLower(strings.TrimSpace(q.Get("type")))
	if networkType != "xhttp" && networkType != "splithttp" {
		return nil, fmt.Errorf("unsupported transport type %q: expected xhttp", networkType)
	}

	security := strings.ToLower(strings.TrimSpace(q.Get("security")))
	if security != "tls" {
		return nil, fmt.Errorf("unsupported security %q: expected tls", security)
	}

	enc := strings.ToLower(strings.TrimSpace(q.Get("encryption")))
	if enc != "" && enc != "none" {
		return nil, fmt.Errorf("unsupported VLESS encryption %q", enc)
	}

	mode := strings.ToLower(strings.TrimSpace(q.Get("mode")))
	if !allowedXHTTPModes[mode] {
		return nil, fmt.Errorf("unsupported xhttp mode %q", mode)
	}
	if mode == "" {
		mode = "auto"
	}

	path := strings.TrimSpace(q.Get("path"))
	if path == "" {
		path = "/"
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}

	sni := strings.TrimSpace(q.Get("sni"))
	if sni == "" {
		sni = host
	}

	httpHost := strings.TrimSpace(q.Get("host"))
	if httpHost == "" {
		httpHost = sni
	}

	fp := strings.TrimSpace(q.Get("fp"))
	var alpn []string
	if rawAlpn := strings.TrimSpace(q.Get("alpn")); rawAlpn != "" {
		for _, item := range strings.Split(rawAlpn, ",") {
			if p := strings.TrimSpace(item); p != "" {
				alpn = append(alpn, p)
			}
		}
	}

	allowInsecure := false
	if ins := strings.TrimSpace(q.Get("allowInsecure")); ins == "1" || strings.EqualFold(ins, "true") {
		allowInsecure = true
	}

	return &VLESSXHTTPConfig{
		UUID:          uuid,
		Address:       host,
		Port:          uint16(portNum),
		ServerName:    sni,
		Host:          httpHost,
		Path:          path,
		Mode:          mode,
		ALPN:          alpn,
		Fingerprint:   fp,
		AllowInsecure: allowInsecure,
		Extra:         strings.TrimSpace(q.Get("extra")),
		Remark:        strings.TrimSpace(u.Fragment),
	}, nil
}

// RedactedString returns a safe log-friendly summary without UUID, server address, SNI, path, or extra secrets.
func (c *VLESSXHTTPConfig) RedactedString() string {
	if c == nil {
		return "<nil>"
	}
	return fmt.Sprintf("vless+xhttp+tls://[redacted]:%d (mode=%s)", c.Port, c.Mode)
}

func (c *VLESSXHTTPConfig) String() string {
	return c.RedactedString()
}

func isLikelyUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if ch != '-' {
				return false
			}
			continue
		}
		isHex := (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F')
		if !isHex {
			return false
		}
	}
	return true
}
