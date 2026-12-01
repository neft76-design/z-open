package core

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// EngineForProtocol returns the execution engine for a given outbound configuration:
// "xray" for VLESS, VMess, Trojan, Shadowsocks, SOCKS5, HTTP;
// "singbox" for Hysteria2, TUIC, WireGuard, AmneziaWG.
func EngineForProtocol(cfg *VPNOutboundConfig) string {
	if cfg == nil {
		return "xray"
	}
	switch strings.ToLower(strings.TrimSpace(cfg.Protocol)) {
	case "hysteria2", "tuic", "wireguard", "amneziawg":
		return "singbox"
	default:
		return "xray"
	}
}

func getQueryCI(q url.Values, keys ...string) string {
	for _, want := range keys {
		if v := strings.TrimSpace(q.Get(want)); v != "" {
			return v
		}
		lw := strings.ToLower(want)
		for k, vals := range q {
			if strings.ToLower(k) == lw && len(vals) > 0 && strings.TrimSpace(vals[0]) != "" {
				return strings.TrimSpace(vals[0])
			}
		}
	}
	return ""
}

func parseCSVTrimmed(raw string) []string {
	var out []string
	for _, p := range strings.Split(raw, ",") {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func parseIntListCSV(raw string) []int {
	var out []int
	for _, p := range parseCSVTrimmed(raw) {
		if n, err := strconv.Atoi(p); err == nil {
			out = append(out, n)
		}
	}
	return out
}

func parseVMessURI(raw string) (*VPNOutboundConfig, error) {
	payload := strings.TrimSpace(strings.TrimPrefix(raw, "vmess://"))
	if i := strings.IndexByte(payload, '#'); i >= 0 {
		payload = payload[:i]
	}
	dec, err := decodeBase64Any(payload)
	if err != nil {
		return nil, errors.New("invalid VMess base64 payload")
	}
	var obj map[string]any
	if err := json.Unmarshal(dec, &obj); err != nil {
		return nil, errors.New("invalid VMess JSON payload")
	}
	addr := strings.TrimSpace(anyToString(obj["add"]))
	if addr == "" {
		return nil, errors.New("missing VMess server address")
	}
	portNum := anyToInt(obj["port"])
	if portNum < 1 || portNum > 65535 {
		return nil, fmt.Errorf("invalid VMess port %d", portNum)
	}
	uuid := strings.TrimSpace(anyToString(obj["id"]))
	if uuid == "" {
		return nil, errors.New("missing VMess UUID")
	}
	netType := strings.ToLower(strings.TrimSpace(anyToString(obj["net"])))
	if netType == "" {
		netType = "tcp"
	}
	sec := "none"
	if strings.EqualFold(anyToString(obj["tls"]), "tls") {
		sec = "tls"
	}
	sni := strings.TrimSpace(anyToString(obj["sni"]))
	httpHost := strings.TrimSpace(anyToString(obj["host"]))
	if sni == "" {
		if httpHost != "" {
			sni = httpHost
		} else {
			sni = addr
		}
	}
	path := strings.TrimSpace(anyToString(obj["path"]))
	if path == "" && (netType == "ws" || netType == "httpupgrade") {
		path = "/"
	}
	method := strings.TrimSpace(anyToString(obj["scy"]))
	if method == "" {
		method = "auto"
	}
	return &VPNOutboundConfig{
		Protocol:      "vmess",
		Transport:     netType,
		Security:      sec,
		Credential:    uuid,
		Method:        method,
		AlterID:       anyToInt(obj["aid"]),
		Address:       addr,
		Port:          uint16(portNum),
		ServerName:    sni,
		Host:          httpHost,
		Path:          path,
		ServiceName:   strings.TrimSpace(anyToString(obj["path"])),
		ALPN:          parseALPNList(anyToString(obj["alpn"])),
		Fingerprint:   strings.TrimSpace(anyToString(obj["fp"])),
		AllowInsecure: parseBoolFlag(anyToString(obj["allowInsecure"])),
		Remark:        strings.TrimSpace(anyToString(obj["ps"])),
	}, nil
}

func parseHysteria2URI(u *url.URL) (*VPNOutboundConfig, error) {
	host, portNum, err := parseHostPortWithDefault(u, 443)
	if err != nil {
		return nil, err
	}
	q := u.Query()
	pw := ""
	if u.User != nil {
		pw = u.User.Username()
		if p2, has := u.User.Password(); has && p2 != "" {
			pw = u.User.Username() + ":" + p2
		}
	}
	if strings.TrimSpace(pw) == "" {
		pw = getQueryCI(q, "auth", "password")
	}
	if strings.TrimSpace(pw) == "" {
		return nil, errors.New("missing Hysteria2 password")
	}
	sni := getQueryCI(q, "sni", "serverName", "peer")
	if sni == "" {
		sni = host
	}
	up, _ := strconv.Atoi(getQueryCI(q, "upmbps", "up_mbps", "up"))
	down, _ := strconv.Atoi(getQueryCI(q, "downmbps", "down_mbps", "down"))
	alpn := parseALPNList(getQueryCI(q, "alpn"))
	if len(alpn) == 0 {
		alpn = []string{"h3"}
	}
	return &VPNOutboundConfig{
		Protocol:      "hysteria2",
		Transport:     "quic",
		Security:      "tls",
		Credential:    pw,
		Address:       host,
		Port:          portNum,
		ServerName:    sni,
		ALPN:          alpn,
		AllowInsecure: parseBoolFlag(getQueryCI(q, "insecure", "allowInsecure", "allow_insecure")),
		ObfsType:      strings.ToLower(getQueryCI(q, "obfs")),
		ObfsPassword:  getQueryCI(q, "obfs-password", "obfs_password"),
		UpMbps:        up,
		DownMbps:      down,
		Remark:        strings.TrimSpace(u.Fragment),
	}, nil
}

func parseTuicURI(u *url.URL) (*VPNOutboundConfig, error) {
	host, portNum, err := parseHostPortWithDefault(u, 443)
	if err != nil {
		return nil, err
	}
	if u.User == nil || strings.TrimSpace(u.User.Username()) == "" {
		return nil, errors.New("missing TUIC UUID")
	}
	uuid := strings.TrimSpace(u.User.Username())
	pw, _ := u.User.Password()
	q := u.Query()
	sni := getQueryCI(q, "sni", "serverName")
	if sni == "" {
		sni = host
	}
	cc := getQueryCI(q, "congestion_control", "congestion")
	if cc == "" {
		cc = "bbr"
	}
	relay := getQueryCI(q, "udp_relay_mode")
	if relay == "" {
		relay = "native"
	}
	alpn := parseALPNList(getQueryCI(q, "alpn"))
	if len(alpn) == 0 {
		alpn = []string{"h3"}
	}
	return &VPNOutboundConfig{
		Protocol:          "tuic",
		Transport:         "quic",
		Security:          "tls",
		Credential:        pw,
		Username:          uuid,
		Address:           host,
		Port:              portNum,
		ServerName:        sni,
		ALPN:              alpn,
		AllowInsecure:     parseBoolFlag(getQueryCI(q, "allow_insecure", "allowInsecure", "insecure")),
		CongestionControl: cc,
		UDPRelayMode:      relay,
		Remark:            strings.TrimSpace(u.Fragment),
	}, nil
}

func parseWireGuardURI(u *url.URL, forceAmnezia bool) (*VPNOutboundConfig, error) {
	host, portNum, err := parseHostPortWithDefault(u, 51820)
	if err != nil {
		return nil, err
	}
	q := u.Query()
	priv := getQueryCI(q, "private_key", "privateKey")
	pub := getQueryCI(q, "public_key", "publicKey")
	psk := getQueryCI(q, "pre_shared_key", "preSharedKey", "psk")
	if u.User != nil {
		if priv == "" && u.User.Username() != "" {
			priv = u.User.Username()
		}
		if pw, has := u.User.Password(); has && psk == "" {
			psk = pw
		}
	}
	if strings.TrimSpace(priv) == "" || strings.TrimSpace(pub) == "" {
		return nil, errors.New("WireGuard/AmneziaWG requires private_key and public_key")
	}
	addrs := parseCSVTrimmed(getQueryCI(q, "address", "local_address", "localAddress"))
	if len(addrs) == 0 {
		addrs = []string{"10.0.0.2/32"}
	}
	allowed := parseCSVTrimmed(getQueryCI(q, "allowed_ips", "allowedIps"))
	if len(allowed) == 0 {
		allowed = []string{"0.0.0.0/0"}
	}
	mtu, _ := strconv.Atoi(getQueryCI(q, "mtu"))
	reserved := parseIntListCSV(getQueryCI(q, "reserved"))

	am, hasAm := parseAmneziaQuery(q)
	proto := "wireguard"
	sec := "wg"
	if forceAmnezia || hasAm {
		proto = "amneziawg"
		sec = "noise"
	}
	return &VPNOutboundConfig{
		Protocol:       proto,
		Transport:      "udp",
		Security:       sec,
		Credential:     "wireguard-key",
		Address:        host,
		Port:           portNum,
		WGPrivateKey:   priv,
		WGPublicKey:    pub,
		WGPresharedKey: psk,
		WGAddresses:    addrs,
		WGAllowedIPs:   allowed,
		WGReserved:     reserved,
		WGMTU:          mtu,
		Amnezia:        am,
		Remark:         strings.TrimSpace(u.Fragment),
	}, nil
}

func parseAmneziaQuery(q url.Values) (*AmneziaWGParams, bool) {
	am := &AmneziaWGParams{}
	hasAny := false
	setInt := func(dst *int, keys ...string) {
		if v := getQueryCI(q, keys...); v != "" {
			if n, err := strconv.Atoi(v); err == nil {
				*dst = n
				hasAny = true
			}
		}
	}
	setStr := func(dst *string, keys ...string) {
		if v := getQueryCI(q, keys...); v != "" {
			*dst = v
			hasAny = true
		}
	}
	setInt(&am.Jc, "jc")
	setInt(&am.Jmin, "jmin")
	setInt(&am.Jmax, "jmax")
	setInt(&am.S1, "s1")
	setInt(&am.S2, "s2")
	setInt(&am.S3, "s3")
	setInt(&am.S4, "s4")
	setInt(&am.Itime, "itime")
	setStr(&am.H1, "h1")
	setStr(&am.H2, "h2")
	setStr(&am.H3, "h3")
	setStr(&am.H4, "h4")
	setStr(&am.I1, "i1")
	setStr(&am.I2, "i2")
	setStr(&am.I3, "i3")
	setStr(&am.I4, "i4")
	setStr(&am.I5, "i5")
	setStr(&am.J1, "j1")
	setStr(&am.J2, "j2")
	setStr(&am.J3, "j3")
	if !hasAny {
		return nil, false
	}
	return am, true
}

func looksLikeWireGuardConf(raw string) bool {
	low := strings.ToLower(raw)
	return strings.Contains(low, "[interface]") && strings.Contains(low, "[peer]")
}

// ParseWireGuardConf parses standard WireGuard or AmneziaWG 1.0/2.0 .conf files.
func ParseWireGuardConf(raw string) (*VPNOutboundConfig, error) {
	if !looksLikeWireGuardConf(raw) {
		return nil, errors.New("missing [Interface] or [Peer] section")
	}
	section := ""
	var priv, pub, psk, endpoint, dnsStr, remark string
	var addrs, allowed []string
	var mtu int
	am := &AmneziaWGParams{}
	hasAm := false

	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		ln := strings.TrimSpace(line)
		if ln == "" {
			continue
		}
		if strings.HasPrefix(ln, "#") || strings.HasPrefix(ln, ";") {
			if remark == "" && strings.Contains(strings.ToLower(ln), "name") {
				remark = strings.TrimSpace(strings.TrimLeft(ln, "#;"))
			}
			continue
		}
		if strings.HasPrefix(ln, "[") && strings.HasSuffix(ln, "]") {
			section = strings.ToLower(strings.TrimSpace(ln[1 : len(ln)-1]))
			continue
		}
		eq := strings.IndexByte(ln, '=')
		if eq < 0 {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(ln[:eq]))
		v := strings.TrimSpace(ln[eq+1:])
		if v == "" {
			continue
		}
		switch section {
		case "interface":
			switch k {
			case "privatekey":
				priv = v
			case "address":
				for _, a := range parseCSVTrimmed(v) {
					if !strings.Contains(a, ":") { // keep IPv4 addresses by default for Wintun IPv4 pool
						addrs = append(addrs, a)
					}
				}
			case "mtu":
				mtu, _ = strconv.Atoi(v)
			case "dns":
				dnsStr = v
			case "jc":
				am.Jc, _ = strconv.Atoi(v)
				hasAm = true
			case "jmin":
				am.Jmin, _ = strconv.Atoi(v)
				hasAm = true
			case "jmax":
				am.Jmax, _ = strconv.Atoi(v)
				hasAm = true
			case "s1":
				am.S1, _ = strconv.Atoi(v)
				hasAm = true
			case "s2":
				am.S2, _ = strconv.Atoi(v)
				hasAm = true
			case "s3":
				am.S3, _ = strconv.Atoi(v)
				hasAm = true
			case "s4":
				am.S4, _ = strconv.Atoi(v)
				hasAm = true
			case "itime":
				am.Itime, _ = strconv.Atoi(v)
				hasAm = true
			case "h1":
				am.H1 = v
				hasAm = true
			case "h2":
				am.H2 = v
				hasAm = true
			case "h3":
				am.H3 = v
				hasAm = true
			case "h4":
				am.H4 = v
				hasAm = true
			case "i1":
				am.I1 = v
				hasAm = true
			case "i2":
				am.I2 = v
				hasAm = true
			case "i3":
				am.I3 = v
				hasAm = true
			case "i4":
				am.I4 = v
				hasAm = true
			case "i5":
				am.I5 = v
				hasAm = true
			case "j1":
				am.J1 = v
				hasAm = true
			case "j2":
				am.J2 = v
				hasAm = true
			case "j3":
				am.J3 = v
				hasAm = true
			}
		case "peer":
			switch k {
			case "publickey":
				pub = v
			case "presharedkey":
				psk = v
			case "endpoint":
				endpoint = v
			case "allowedips":
				for _, ip := range parseCSVTrimmed(v) {
					if !strings.Contains(ip, ":") {
						allowed = append(allowed, ip)
					}
				}
			}
		}
	}
	_ = dnsStr
	if priv == "" || pub == "" || endpoint == "" {
		return nil, errors.New("WireGuard .conf requires PrivateKey, PublicKey, and Endpoint")
	}
	host, portStr, err := net.SplitHostPort(endpoint)
	if err != nil {
		return nil, fmt.Errorf("invalid WireGuard Endpoint %q", endpoint)
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum < 1 || portNum > 65535 {
		return nil, fmt.Errorf("invalid WireGuard Endpoint port %q", portStr)
	}
	if len(addrs) == 0 {
		addrs = []string{"10.0.0.2/32"}
	}
	if len(allowed) == 0 {
		allowed = []string{"0.0.0.0/0"}
	}
	proto, sec := "wireguard", "wg"
	var amPtr *AmneziaWGParams
	if hasAm {
		proto, sec = "amneziawg", "noise"
		amPtr = am
	}
	return &VPNOutboundConfig{
		Protocol:       proto,
		Transport:      "udp",
		Security:       sec,
		Credential:     "wireguard-conf",
		Address:        strings.TrimSpace(host),
		Port:           uint16(portNum),
		WGPrivateKey:   priv,
		WGPublicKey:    pub,
		WGPresharedKey: psk,
		WGAddresses:    addrs,
		WGAllowedIPs:   allowed,
		WGMTU:          mtu,
		Amnezia:        amPtr,
		Remark:         remark,
	}, nil
}

func parseSocksOrHTTPURI(u *url.URL, proto string) (*VPNOutboundConfig, error) {
	defPort := uint16(1080)
	if proto == "http" {
		defPort = 8080
		if strings.EqualFold(u.Scheme, "https") {
			defPort = 443
		}
	}
	host, portNum, err := parseHostPortWithDefault(u, defPort)
	if err != nil {
		return nil, err
	}
	var user, pass string
	if u.User != nil {
		user = u.User.Username()
		pass, _ = u.User.Password()
	}
	sec := "none"
	if strings.EqualFold(u.Scheme, "https") {
		sec = "tls"
	}
	return &VPNOutboundConfig{
		Protocol:      proto,
		Transport:     "tcp",
		Security:      sec,
		Username:      user,
		Credential:    pass,
		Address:       host,
		Port:          portNum,
		ServerName:    host,
		AllowInsecure: parseBoolFlag(u.Query().Get("insecure")),
		Remark:        strings.TrimSpace(u.Fragment),
	}, nil
}

func parseHostPortWithDefault(u *url.URL, fallback uint16) (string, uint16, error) {
	host := strings.TrimSpace(u.Hostname())
	if host == "" {
		return "", 0, errors.New("missing server address")
	}
	portStr := u.Port()
	if portStr == "" {
		return host, fallback, nil
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum < 1 || portNum > 65535 {
		return "", 0, fmt.Errorf("invalid server port %q", portStr)
	}
	return host, uint16(portNum), nil
}

func anyToString(v any) string {
	if v == nil {
		return ""
	}
	switch t := v.(type) {
	case string:
		return t
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	case int:
		return strconv.Itoa(t)
	case bool:
		if t {
			return "true"
		}
		return "false"
	default:
		return fmt.Sprint(t)
	}
}

func anyToInt(v any) int {
	switch t := v.(type) {
	case int:
		return t
	case float64:
		return int(t)
	case json.Number:
		n, _ := t.Int64()
		return int(n)
	case string:
		n, _ := strconv.Atoi(strings.TrimSpace(t))
		return n
	default:
		return 0
	}
}

// ImportedServer bundles a parsed VPNOutboundConfig together with the clean canonical raw payload
// needed to seal it in DPAPI for the controller service.
type ImportedServer struct {
	Raw    string
	Config *VPNOutboundConfig
}

// ParseMultiImport imports a single URI, multi-line subscription text, Base64-encoded URI list,
// WireGuard/AmneziaWG .conf file, or Xray/sing-box JSON subscription.
func ParseMultiImport(raw string) ([]ImportedServer, error) {
	trimmed := strings.TrimSpace(strings.TrimPrefix(raw, "\uFEFF"))
	if trimmed == "" {
		return nil, errors.New("empty import text")
	}
	if looksLikeWireGuardConf(trimmed) {
		cfg, err := ParseWireGuardConf(trimmed)
		if err != nil {
			return nil, err
		}
		return []ImportedServer{{Raw: trimmed, Config: cfg}}, nil
	}
	if items := parseURILines(trimmed); len(items) > 0 {
		return items, nil
	}
	if dec, err := decodeBase64Any(trimmed); err == nil {
		decStr := strings.TrimSpace(strings.TrimPrefix(string(dec), "\uFEFF"))
		if looksLikeWireGuardConf(decStr) {
			if cfg, err := ParseWireGuardConf(decStr); err == nil {
				return []ImportedServer{{Raw: decStr, Config: cfg}}, nil
			}
		}
		if items := parseURILines(decStr); len(items) > 0 {
			return items, nil
		}
	}
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		if items := parseJSONImport(trimmed); len(items) > 0 {
			return items, nil
		}
	}
	// Single strict check to bubble up meaningful syntax error
	cfg, err := ParseVPNURI(trimmed)
	if err != nil {
		return nil, err
	}
	return []ImportedServer{{Raw: trimmed, Config: cfg}}, nil
}

func parseURILines(body string) []ImportedServer {
	var out []ImportedServer
	for _, ln := range strings.Split(strings.ReplaceAll(body, "\r\n", "\n"), "\n") {
		t := strings.TrimSpace(ln)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		if cfg, err := ParseVPNURI(t); err == nil {
			out = append(out, ImportedServer{Raw: t, Config: cfg})
		}
	}
	return out
}

func parseJSONImport(body string) []ImportedServer {
	var root any
	if err := json.Unmarshal([]byte(body), &root); err != nil {
		return nil
	}
	var objs []map[string]any
	switch v := root.(type) {
	case []any:
		for _, item := range v {
			if m, ok := item.(map[string]any); ok {
				if arr, ok := m["outbounds"].([]any); ok {
					for _, ob := range arr {
						if om, ok := ob.(map[string]any); ok {
							objs = append(objs, om)
						}
					}
				} else {
					objs = append(objs, m)
				}
			}
		}
	case map[string]any:
		if arr, ok := v["outbounds"].([]any); ok {
			for _, ob := range arr {
				if om, ok := ob.(map[string]any); ok {
					objs = append(objs, om)
				}
			}
		} else {
			objs = append(objs, v)
		}
	}
	var out []ImportedServer
	for _, om := range objs {
		if srv, ok := convertJSONOutbound(om); ok {
			out = append(out, srv)
		}
	}
	return out
}

func convertJSONOutbound(om map[string]any) (ImportedServer, bool) {
	proto := strings.ToLower(anyToString(om["protocol"]))
	if proto == "" {
		proto = strings.ToLower(anyToString(om["type"]))
	}
	if proto == "" || proto == "freedom" || proto == "direct" || proto == "block" || proto == "blackhole" || proto == "dns" {
		return ImportedServer{}, false
	}
	remark := anyToString(om["tag"])

	// sing-box flat outbound format
	if server := anyToString(om["server"]); server != "" {
		portNum := anyToInt(om["server_port"])
		if portNum < 1 || portNum > 65535 {
			return ImportedServer{}, false
		}
		u := url.URL{Host: net.JoinHostPort(server, strconv.Itoa(portNum)), Fragment: remark}
		q := url.Values{}
		switch proto {
		case "vless":
			u.Scheme = "vless"
			u.User = url.User(anyToString(om["uuid"]))
			q.Set("type", "tcp")
			if tlsMap, ok := om["tls"].(map[string]any); ok && parseBoolFlag(anyToString(tlsMap["enabled"])) {
				q.Set("security", "tls")
				if sni := anyToString(tlsMap["server_name"]); sni != "" {
					q.Set("sni", sni)
				}
				if realMap, ok := tlsMap["reality"].(map[string]any); ok && parseBoolFlag(anyToString(realMap["enabled"])) {
					q.Set("security", "reality")
					q.Set("pbk", anyToString(realMap["public_key"]))
					q.Set("sid", anyToString(realMap["short_id"]))
				}
			} else {
				q.Set("security", "none")
			}
			if trMap, ok := om["transport"].(map[string]any); ok {
				if tt := anyToString(trMap["type"]); tt != "" {
					q.Set("type", tt)
				}
				if p := anyToString(trMap["path"]); p != "" {
					q.Set("path", p)
				}
				if h := anyToString(trMap["host"]); h != "" {
					q.Set("host", h)
				}
			}
		case "trojan":
			u.Scheme = "trojan"
			u.User = url.User(anyToString(om["password"]))
			if tlsMap, ok := om["tls"].(map[string]any); ok {
				if sni := anyToString(tlsMap["server_name"]); sni != "" {
					q.Set("sni", sni)
				}
			}
		case "shadowsocks":
			u.Scheme = "ss"
			u.User = url.UserPassword(anyToString(om["method"]), anyToString(om["password"]))
		case "hysteria2":
			u.Scheme = "hysteria2"
			u.User = url.User(anyToString(om["password"]))
			if tlsMap, ok := om["tls"].(map[string]any); ok {
				if sni := anyToString(tlsMap["server_name"]); sni != "" {
					q.Set("sni", sni)
				}
				if parseBoolFlag(anyToString(tlsMap["insecure"])) {
					q.Set("insecure", "1")
				}
			}
		case "tuic":
			u.Scheme = "tuic"
			u.User = url.UserPassword(anyToString(om["uuid"]), anyToString(om["password"]))
			if tlsMap, ok := om["tls"].(map[string]any); ok {
				if sni := anyToString(tlsMap["server_name"]); sni != "" {
					q.Set("sni", sni)
				}
			}
		default:
			return ImportedServer{}, false
		}
		u.RawQuery = q.Encode()
		raw := u.String()
		if cfg, err := ParseVPNURI(raw); err == nil {
			return ImportedServer{Raw: raw, Config: cfg}, true
		}
		return ImportedServer{}, false
	}

	// Xray nested settings format
	settings, _ := om["settings"].(map[string]any)
	stream, _ := om["streamSettings"].(map[string]any)
	if settings == nil {
		return ImportedServer{}, false
	}
	switch proto {
	case "vless":
		vnext, _ := settings["vnext"].([]any)
		if len(vnext) == 0 {
			return ImportedServer{}, false
		}
		node, _ := vnext[0].(map[string]any)
		users, _ := node["users"].([]any)
		if len(users) == 0 {
			return ImportedServer{}, false
		}
		user, _ := users[0].(map[string]any)
		host := anyToString(node["address"])
		portNum := anyToInt(node["port"])
		u := url.URL{
			Scheme:   "vless",
			User:     url.User(anyToString(user["id"])),
			Host:     net.JoinHostPort(host, strconv.Itoa(portNum)),
			Fragment: remark,
		}
		q := url.Values{}
		if stream != nil {
			if netType := anyToString(stream["network"]); netType != "" {
				q.Set("type", netType)
			}
			if sec := anyToString(stream["security"]); sec != "" {
				q.Set("security", sec)
			}
			if tlsObj, ok := stream["tlsSettings"].(map[string]any); ok {
				if sni := anyToString(tlsObj["serverName"]); sni != "" {
					q.Set("sni", sni)
				}
			}
			if xh, ok := stream["xhttpSettings"].(map[string]any); ok {
				if p := anyToString(xh["path"]); p != "" {
					q.Set("path", p)
				}
				if h := anyToString(xh["host"]); h != "" {
					q.Set("host", h)
				}
				if m := anyToString(xh["mode"]); m != "" {
					q.Set("mode", m)
				}
			}
		}
		u.RawQuery = q.Encode()
		raw := u.String()
		if cfg, err := ParseVPNURI(raw); err == nil {
			return ImportedServer{Raw: raw, Config: cfg}, true
		}
	case "trojan":
		servers, _ := settings["servers"].([]any)
		if len(servers) == 0 {
			return ImportedServer{}, false
		}
		node, _ := servers[0].(map[string]any)
		u := url.URL{
			Scheme:   "trojan",
			User:     url.User(anyToString(node["password"])),
			Host:     net.JoinHostPort(anyToString(node["address"]), strconv.Itoa(anyToInt(node["port"]))),
			Fragment: remark,
		}
		raw := u.String()
		if cfg, err := ParseVPNURI(raw); err == nil {
			return ImportedServer{Raw: raw, Config: cfg}, true
		}
	}
	return ImportedServer{}, false
}
