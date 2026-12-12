//go:build windows

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/vital/snc/core"
	"github.com/vital/snc/drivers/wfp"
	"github.com/vital/snc/transports/xray"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
)

const appVersion = "snc-service 1.0.3"

func main() {
	mode := flag.String("mode", "", "operation mode: version|validate-config|seal-vless|apply-barrier|verify-barrier|clear-barrier|run-foreground|service|install|uninstall|launch-pool1|launch-pool2|ctl")
	policyPath := flag.String("policy", "", "path to PoolPolicy JSON file")
	vlessFile := flag.String("vless-uri-file", "", "path to plaintext file containing VPN URI (vless/trojan/ss)")
	vlessDpapiFile := flag.String("vless-dpapi-file", "", "path to LocalMachine DPAPI-sealed VPN URI file")
	vlessStdin := flag.Bool("vless-uri-stdin", false, "read VPN URI from stdin")
	outPath := flag.String("out", "", "output path for seal-vless")
	dllPath := flag.String("dll", "", "path to snc-env-guard.dll for launch-pool1/launch-pool2")
	targetExe := flag.String("target", "", "target executable path for launch-pool1/launch-pool2")
	removeBarrier := flag.Bool("remove-barrier", false, "also remove SNC WFP barriers during uninstall (explicit opt-in per D09)")
	ctlCmd := flag.String("cmd", "status", "control pipe command for --mode=ctl: status|stop-pool|start-pool")
	poolID := flag.String("pool", "", "pool ID for --mode=ctl or --mode=launch-pool1 (defaults to pool1)")
	flag.Parse()

	isSvc, err := svc.IsWindowsService()
	if err == nil && isSvc && (*mode == "" || *mode == "service") {
		if strings.TrimSpace(*policyPath) != "" {
			logPath := filepath.Join(filepath.Dir(*policyPath), "snc-service.log")
			rotateLogIfLarge(logPath, 5*1024*1024)
			if lf, lErr := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600); lErr == nil {
				log.SetOutput(lf)
				defer lf.Close()
			}
		}
		pol, outbounds, err := loadMultiPoolInputs(*policyPath, *vlessFile, *vlessDpapiFile, false)
		if err != nil {
			log.Fatalf("service config load failed: %v", err)
		}
		if err := svc.Run(serviceName, &sncService{pol: pol, outbounds: outbounds}); err != nil {
			log.Fatalf("svc.Run failed: %v", err)
		}
		return
	}

	switch *mode {
	case "version":
		fmt.Println(appVersion)
	case "validate-config":
		pol, outbounds, err := loadMultiPoolInputs(*policyPath, *vlessFile, *vlessDpapiFile, *vlessStdin)
		if err != nil {
			log.Fatalf("validate-config input error: %v", err)
		}
		pools := pol.AllVpnPools()
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		uplinkName := ""
		if pol.SystemWideDefault {
			if up, uErr := xray.DetectPhysicalUplink(); uErr == nil && up != nil {
				uplinkName = up.Name
			}
		}
		relayPorts := allocatePoolRelayPorts(pools)
		for i, pool := range pools {
			cfgJSON, runner, err := buildPoolEngineAndConfig(pol, pool, outbounds[i], uplinkName, relayPorts)
			if err != nil {
				log.Fatalf("build config (%s) error: %v", pool.ID, err)
			}
			out, err := runner.ValidateConfig(ctx, cfgJSON)
			if err != nil {
				log.Fatalf("transport validation (%s) failed: %v", pool.ID, err)
			}
			fmt.Printf("OK [%s]: %s\n%s", pool.ID, outbounds[i].RedactedString(), out)
		}
	case "seal-vless":
		if strings.TrimSpace(*outPath) == "" {
			log.Fatal("--out is required for seal-vless")
		}
		b, err := io.ReadAll(io.LimitReader(os.Stdin, 8192))
		if err != nil {
			log.Fatalf("read stdin: %v", err)
		}
		rawURI := strings.TrimSpace(string(bytes.TrimPrefix(b, []byte{0xEF, 0xBB, 0xBF})))
		parsed, err := core.ParseVPNURI(rawURI)
		if err != nil {
			log.Fatalf("invalid VPN URI: %v", err)
		}
		blob, err := core.ProtectLocalMachine([]byte(rawURI))
		if err != nil {
			log.Fatalf("DPAPI ProtectLocalMachine failed: %v", err)
		}
		if err := core.WriteSystemAdminFile(*outPath, blob); err != nil {
			log.Fatalf("WriteSystemAdminFile failed: %v", err)
		}
		fmt.Printf("OK: sealed %s\n", parsed.RedactedString())
	case "apply-barrier":
		pol, err := loadPolicy(*policyPath)
		if err != nil {
			log.Fatalf("policy error: %v", err)
		}
		m := wfp.NewManager()
		if err := m.ApplyStaticBarriers(pol); err != nil {
			log.Fatalf("ApplyStaticBarriers failed: %v", err)
		}
		st, err := m.VerifyBarriers()
		if err != nil {
			log.Fatalf("VerifyBarriers failed: %v", err)
		}
		printJSON(st)
	case "verify-barrier":
		st, err := wfp.NewManager().VerifyBarriers()
		if err != nil {
			log.Fatalf("VerifyBarriers failed: %v", err)
		}
		printJSON(st)
	case "clear-barrier":
		if err := wfp.NewManager().ClearAll(); err != nil {
			log.Fatalf("ClearAll failed: %v", err)
		}
		fmt.Println("OK: cleared SNC WFP barriers")
	case "run-foreground":
		pol, outbounds, err := loadMultiPoolInputs(*policyPath, *vlessFile, *vlessDpapiFile, *vlessStdin)
		if err != nil {
			log.Fatalf("run-foreground input error: %v", err)
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		if err := runController(ctx, pol, outbounds, nil); err != nil {
			log.Fatalf("controller error: %v", err)
		}
	case "install":
		exePath, err := os.Executable()
		if err != nil {
			log.Fatalf("os.Executable: %v", err)
		}
		if *policyPath == "" {
			log.Fatal("--policy is required for install")
		}
		if _, err := loadPolicy(*policyPath); err != nil {
			log.Fatalf("install policy error: %v", err)
		}
		if *vlessDpapiFile == "" {
			log.Fatal("--vless-dpapi-file is required for install")
		}
		if err := installWindowsService(exePath, *policyPath, *vlessDpapiFile); err != nil {
			log.Fatalf("install service failed: %v", err)
		}
		fmt.Printf("OK: installed service %s\n", serviceName)
	case "uninstall":
		if err := uninstallWindowsService(); err != nil {
			if !(*removeBarrier && errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST)) {
				log.Fatalf("uninstall service failed: %v", err)
			}
			fmt.Printf("OK: service %s already absent\n", serviceName)
		} else {
			fmt.Printf("OK: uninstalled service %s\n", serviceName)
		}
		if *removeBarrier {
			m := wfp.NewManager()
			if err := m.ClearAll(); err != nil {
				log.Fatalf("clear WFP barriers failed: %v", err)
			}
			st, err := m.VerifyBarriers()
			if err != nil {
				log.Fatalf("VerifyBarriers after ClearAll failed: %v", err)
			}
			printJSON(st)
		}
	case "ctl":
		resp, err := SendControlCommand(ControlRequest{
			Cmd:    strings.TrimSpace(*ctlCmd),
			PoolID: strings.TrimSpace(*poolID),
		}, 20*time.Second)
		if err != nil {
			log.Fatalf("ctl failed: %v", err)
		}
		printJSON(resp)
		if !resp.OK {
			os.Exit(1)
		}
	case "launch-pool1", "launch-pool2":
		pol, err := loadPolicy(*policyPath)
		if err != nil {
			log.Fatalf("policy error: %v", err)
		}
		if strings.TrimSpace(*targetExe) == "" {
			log.Fatal("--target is required")
		}
		guardDLL := strings.TrimSpace(*dllPath)
		if guardDLL == "" {
			exe, _ := os.Executable()
			guardDLL = filepath.Join(filepath.Dir(exe), "snc-env-guard.dll")
		}
		pools := pol.AllVpnPools()
		slot := 0
		if strings.TrimSpace(*poolID) != "" {
			found := -1
			for i, p := range pools {
				if strings.EqualFold(p.ID, strings.TrimSpace(*poolID)) {
					found = i
					break
				}
			}
			if found < 0 {
				log.Fatalf("unknown --pool %q", *poolID)
			}
			slot = found
		}
		tunInfo, err := xray.LookupInterfaceLUID(pools[slot].Tun.Name)
		if err != nil {
			log.Fatalf("TUN interface %q unavailable: %v", pools[slot].Tun.Name, err)
		}
		xrayPID, _ := FindProcessPIDByName(filepath.Base(pol.XrayExePath))
		shieldMode := "POOL1"
		if *mode == "launch-pool2" {
			shieldMode = "POOL2"
		}
		exitCode, err := LaunchPoolWithShield(slot, *targetExe, flag.Args(), guardDLL, shieldMode, pol, tunInfo.Index, xrayPID, true)
		if err != nil {
			log.Fatalf("LaunchWithShield failed: %v", err)
		}
		os.Exit(exitCode)
	default:
		flag.Usage()
		os.Exit(2)
	}
}

func loadPolicy(path string) (*core.PoolPolicy, error) {
	if strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf("--policy is required")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	raw = bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})
	var pol core.PoolPolicy
	if err := json.Unmarshal(raw, &pol); err != nil {
		return nil, fmt.Errorf("parse policy JSON: %w", err)
	}
	if err := pol.Validate(); err != nil {
		return nil, err
	}
	return &pol, nil
}

func loadMultiPoolInputs(policyPath, vlessFile, vlessDpapiFile string, fromStdin bool) (*core.PoolPolicy, []*core.VPNOutboundConfig, error) {
	pol, err := loadPolicy(policyPath)
	if err != nil {
		return nil, nil, err
	}
	var primaryURI string
	switch {
	case fromStdin:
		b, err := io.ReadAll(io.LimitReader(os.Stdin, 8192))
		if err != nil {
			return nil, nil, err
		}
		primaryURI = string(bytes.TrimPrefix(b, []byte{0xEF, 0xBB, 0xBF}))
	case strings.TrimSpace(vlessDpapiFile) != "":
		enc, err := os.ReadFile(vlessDpapiFile)
		if err != nil {
			return nil, nil, err
		}
		plain, err := core.UnprotectLocalMachine(enc)
		if err != nil {
			return nil, nil, err
		}
		primaryURI = string(bytes.TrimPrefix(plain, []byte{0xEF, 0xBB, 0xBF}))
	case strings.TrimSpace(vlessFile) != "":
		b, err := os.ReadFile(vlessFile)
		if err != nil {
			return nil, nil, err
		}
		primaryURI = string(bytes.TrimPrefix(b, []byte{0xEF, 0xBB, 0xBF}))
	default:
		return nil, nil, fmt.Errorf("either --vless-dpapi-file, --vless-uri-file, or --vless-uri-stdin is required")
	}

	pools := pol.AllVpnPools()
	outbounds := make([]*core.VPNOutboundConfig, len(pools))
	for i, pool := range pools {
		rawURI := primaryURI
		if strings.TrimSpace(pool.VlessDpapiFile) != "" {
			enc, err := os.ReadFile(pool.VlessDpapiFile)
			if err != nil {
				return nil, nil, fmt.Errorf("pool %s vless_dpapi_file: %w", pool.ID, err)
			}
			plain, err := core.UnprotectLocalMachine(enc)
			if err != nil {
				return nil, nil, fmt.Errorf("pool %s DPAPI unprotect: %w", pool.ID, err)
			}
			rawURI = string(bytes.TrimPrefix(plain, []byte{0xEF, 0xBB, 0xBF}))
		}
		ob, err := core.ParseVPNURI(rawURI)
		if err != nil {
			return nil, nil, fmt.Errorf("pool %s URI: %w", pool.ID, err)
		}
		outbounds[i] = ob
	}
	return pol, outbounds, nil
}

func printJSON(v any) {
	b, _ := json.MarshalIndent(v, "", "  ")
	fmt.Println(string(b))
}

func rotateLogIfLarge(path string, maxBytes int64) {
	st, err := os.Stat(path)
	if err != nil || st.Size() < maxBytes {
		return
	}
	bak := path + ".1"
	_ = os.Remove(bak)
	_ = os.Rename(path, bak)
}

// allocatePoolRelayPorts assigns distinct, bindable 127.0.0.1 TCP ports for cross-pool
// SOCKS5 relaying only when 2+ VPN pools exist. Single-pool setups need no loopback listener,
// avoiding Windows Hyper-V/WinNAT excludedportrange (WSAEACCES) conflicts completely.
func allocatePoolRelayPorts(pools []core.VpnPoolSpec) map[string]uint16 {
	if len(pools) <= 1 {
		return nil
	}
	relayPorts := make(map[string]uint16, len(pools))
	used := make(map[uint16]bool, len(pools))
	var held []net.Listener
	defer func() {
		for _, ln := range held {
			_ = ln.Close()
		}
	}()

	for i, vp := range pools {
		id := strings.ToLower(strings.TrimSpace(vp.ID))
		if id == "" {
			continue
		}
		pref := core.PoolRelayPort(i)
		if pref > 0 && !used[pref] {
			if ln, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", pref)); err == nil {
				held = append(held, ln)
				used[pref] = true
				relayPorts[id] = pref
				continue
			}
		}
		if ln, err := net.Listen("tcp4", "127.0.0.1:0"); err == nil {
			held = append(held, ln)
			if addr, ok := ln.Addr().(*net.TCPAddr); ok && addr.Port > 0 && addr.Port <= 65535 {
				p := uint16(addr.Port)
				used[p] = true
				relayPorts[id] = p
			}
		}
	}
	return relayPorts
}

func buildPoolEngineAndConfig(pol *core.PoolPolicy, pool core.VpnPoolSpec, outbound *core.VPNOutboundConfig, uplinkName string, relayPorts map[string]uint16) ([]byte, *xray.Runner, error) {
	srvIP := strings.TrimSpace(pool.VpnServerIPs[0])
	if relayPorts == nil && len(pol.AllVpnPools()) > 1 {
		relayPorts = allocatePoolRelayPorts(pol.AllVpnPools())
	}
	opts := core.RoutingEngineOptions{
		UplinkInterface:   uplinkName,
		SystemWideDefault: pol.SystemWideDefault,
		DirectApps:        pol.EffectiveDirectApps(),
		StrictVPN:         pool.StrictVPN,
	}
	if core.EngineForProtocol(outbound) == "singbox" {
		sbExe := strings.TrimSpace(pol.SingBoxExePath)
		if sbExe == "" {
			sbExe = filepath.Join(filepath.Dir(pol.XrayExePath), "snc-singbox.exe")
		}
		cfgJSON, err := core.BuildSingBoxConfigWithOptions(pool.Tun, srvIP, outbound, pol.DomainRouting, pool.ID, relayPorts, opts)
		if err != nil {
			return nil, nil, err
		}
		return cfgJSON, xray.NewSingBoxRunner(sbExe), nil
	}
	cfgJSON, err := core.BuildXrayConfigWithOptions(pool.Tun, srvIP, outbound, pol.DomainRouting, pool.ID, relayPorts, opts)
	if err != nil {
		return nil, nil, err
	}
	return cfgJSON, xray.NewRunner(pol.XrayExePath), nil
}
