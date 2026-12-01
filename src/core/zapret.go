package core

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// TargetDPIDirect is the dedicated routing target for the isolated Zapret/Flowseal DPI-Direct pool.
const TargetDPIDirect = "dpi-direct"

// ZapretPolicyConfig configures the optional downloadable Flowseal/zapret-discord-youtube
// DPI-Direct contour running in parallel with SNC VPN pools.
type ZapretPolicyConfig struct {
	Enabled         bool                    `json:"enabled"`
	InstallDir      string                  `json:"install_dir,omitempty"`
	StrategyID      string                  `json:"strategy_id,omitempty"`
	CustomArgs      string                  `json:"custom_args,omitempty"`
	CheckFreeze16KB bool                    `json:"check_freeze_16kb,omitempty"`
	AutoApplyBest   bool                    `json:"auto_apply_best,omitempty"`
	Apps            []string                `json:"apps,omitempty"`
	AppPreset       *DynamicAppPresetConfig `json:"app_preset,omitempty"`
	ProbeTestURLs   []string                `json:"probe_test_urls,omitempty"`
}

// DefaultZapretAppRules returns built-in path-independent rules for Discord and YouTube desktop apps
// (surviving Discord %LOCALAPPDATA%\Discord\app-1.0.xxxx auto-updates and portable builds).
func DefaultZapretAppRules(includeYouTube, includeDiscord bool) []DynamicAppRule {
	var out []DynamicAppRule
	if includeDiscord {
		out = append(out,
			DynamicAppRule{
				ID:                "dpi-app-discord",
				Name:              "Discord (Stable / PTB / Canary)",
				Category:          "messenger",
				ExeNames:          []string{"discord.exe", "discordptb.exe", "discordcanary.exe", "discorddevelopment.exe"},
				PublisherContains: []string{"discord inc"},
				MatchAnyExeByPub:  true,
			},
			DynamicAppRule{
				ID:       "dpi-app-discord-alt",
				Name:     "Vesktop / Legcord / ArmCord",
				Category: "messenger",
				ExeNames: []string{"vesktop.exe", "legcord.exe", "armcord.exe"},
			},
		)
	}
	if includeYouTube {
		out = append(out,
			DynamicAppRule{
				ID:       "dpi-app-yt-music",
				Name:     "YouTube Music Desktop / Pear",
				Category: "media",
				ExeNames: []string{"youtube music.exe", "youtube-music.exe", "ytmdesktop.exe"},
			},
			DynamicAppRule{
				ID:       "dpi-app-freetube",
				Name:     "FreeTube (YouTube-клиент)",
				Category: "media",
				ExeNames: []string{"freetube.exe"},
			},
		)
	}
	return out
}

// HasDiscordDomains reports whether the domain slice contains Discord domains requiring UDP voice / media ports.
func HasDiscordDomains(domains []string) bool {
	for _, d := range domains {
		ld := strings.ToLower(strings.TrimSpace(d))
		if ld == "discord.com" || ld == "discord.media" || ld == "discord.gg" || strings.HasPrefix(ld, "discord") {
			return true
		}
	}
	return false
}

// ZapretStrategyPreset represents one parsed Flowseal general*.bat strategy.
type ZapretStrategyPreset struct {
	ID              string   `json:"id"`
	Name            string   `json:"name"`
	FileName        string   `json:"file_name"`
	QuickTier       bool     `json:"quick_tier"`
	Priority        int      `json:"priority"`
	NeedsTimestamps bool     `json:"needs_timestamps"`
	Summary         string   `json:"summary"`
	TCPDesyncArgs   []string `json:"tcp_desync_args"`
	UDPDesyncArgs   []string `json:"udp_desync_args"`
}

// quickTierPriority defines the top 6 distinct Flowseal strategies used in "Быстрый подбор"
// (ordered by empirical effectiveness on Russian ISP DPI).
var quickTierPriority = map[string]int{
	"general (alt11)":         1,
	"general":                 2,
	"general (alt)":           3,
	"general (fake tls auto)": 4,
	"general (alt10)":         5,
	"general (simple fake)":   6,
}

var numPadRe = regexp.MustCompile(`\d+`)

// ParseFlowsealStrategiesDir scans installDir for Flowseal strategy .bat files (excluding service*.bat)
// and extracts isolated TCP/UDP DPI-desync parameter profiles dynamically.
func ParseFlowsealStrategiesDir(installDir string) ([]ZapretStrategyPreset, error) {
	dir := strings.TrimSpace(installDir)
	if dir == "" {
		return nil, errors.New("empty zapret install directory")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	binDir := filepath.Join(dir, "bin") + string(filepath.Separator)
	listsDir := filepath.Join(dir, "lists") + string(filepath.Separator)

	var presets []ZapretStrategyPreset
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		name := ent.Name()
		lower := strings.ToLower(name)
		if !strings.HasSuffix(lower, ".bat") || strings.HasPrefix(lower, "service") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			continue
		}
		preset, ok := ParseFlowsealBatContent(name, string(raw), binDir, listsDir)
		if !ok {
			continue
		}
		presets = append(presets, preset)
	}

	sort.Slice(presets, func(i, j int) bool {
		if presets[i].Priority != presets[j].Priority {
			return presets[i].Priority < presets[j].Priority
		}
		return naturalSortKey(presets[i].ID) < naturalSortKey(presets[j].ID)
	})

	// Guarantee at least up to 6 quick-tier strategies even if Flowseal renames files in future releases.
	quickCount := 0
	for _, p := range presets {
		if p.QuickTier {
			quickCount++
		}
	}
	for i := range presets {
		if quickCount >= 6 {
			break
		}
		if !presets[i].QuickTier {
			presets[i].QuickTier = true
			quickCount++
		}
	}
	return presets, nil
}

// ParseFlowsealBatContent parses a single Flowseal general*.bat file into a structured preset.
func ParseFlowsealBatContent(fileName, content, binDir, listsDir string) (ZapretStrategyPreset, bool) {
	cmdLine := extractWinwsCommandLine(content)
	if cmdLine == "" {
		return ZapretStrategyPreset{}, false
	}
	// Expand Flowseal batch variables.
	repl := strings.NewReplacer(
		"%BIN%", binDir,
		"%bin%", binDir,
		"%LISTS%", listsDir,
		"%lists%", listsDir,
		"%GameFilterTCP%", "1024-65535",
		"%GameFilterUDP%", "1024-65535",
		"%GameFilter%", "1024-65535",
	)
	cmdLine = repl.Replace(cmdLine)
	tokens := splitBatchArgs(cmdLine)
	if len(tokens) == 0 {
		return ZapretStrategyPreset{}, false
	}

	// Split into --new blocks.
	var blocks [][]string
	var cur []string
	for _, tok := range tokens {
		if tok == "--new" {
			if len(cur) > 0 {
				blocks = append(blocks, cur)
				cur = nil
			}
			continue
		}
		cur = append(cur, tok)
	}
	if len(cur) > 0 {
		blocks = append(blocks, cur)
	}

	var bestTCP []string
	bestTCPScore := -1
	var bestUDP []string
	bestUDPScore := -1

	for _, blk := range blocks {
		isTCP443 := false
		isUDP443 := false
		isGoogle := false
		isGeneral := false
		isIpsetAll := false
		var desync []string

		for _, tok := range blk {
			lt := strings.ToLower(tok)
			if strings.HasPrefix(lt, "--wf-") {
				continue
			}
			if strings.HasPrefix(lt, "--filter-tcp=") {
				ports := strings.TrimPrefix(lt, "--filter-tcp=")
				if ports == "443" || strings.Contains(ports, ",443") || strings.Contains(ports, "443,") {
					isTCP443 = true
				}
				continue
			}
			if strings.HasPrefix(lt, "--filter-udp=") {
				ports := strings.TrimPrefix(lt, "--filter-udp=")
				if ports == "443" || strings.Contains(ports, ",443") || strings.Contains(ports, "443,") {
					isUDP443 = true
				}
				continue
			}
			if strings.HasPrefix(lt, "--hostlist=") {
				if strings.Contains(lt, "list-google.txt") {
					isGoogle = true
				}
				if strings.Contains(lt, "list-general.txt") {
					isGeneral = true
				}
				continue
			}
			if strings.HasPrefix(lt, "--hostlist-") || strings.HasPrefix(lt, "--ipset") || strings.HasPrefix(lt, "--filter-l7=") {
				if strings.Contains(lt, "ipset-all.txt") {
					isIpsetAll = true
				}
				continue
			}
			if isDesyncArg(lt) {
				desync = append(desync, tok)
			}
		}

		if len(desync) == 0 {
			continue
		}
		if isTCP443 {
			score := 1
			if isGoogle {
				score = 3
			} else if isGeneral {
				score = 2
			} else if isIpsetAll {
				score = 0
			}
			if score > bestTCPScore {
				bestTCPScore = score
				bestTCP = desync
			}
		}
		if isUDP443 {
			score := 1
			if isGoogle || isGeneral {
				score = 3
			} else if isIpsetAll {
				score = 1
			}
			if score > bestUDPScore {
				bestUDPScore = score
				bestUDP = desync
			}
		}
	}

	if len(bestTCP) == 0 {
		return ZapretStrategyPreset{}, false
	}
	if len(bestUDP) == 0 {
		// Standard fallback QUIC fake desync when a preset omits UDP/443.
		fakeQuic := filepath.Join(strings.TrimRight(binDir, `\/`), "quic_initial_www_google_com.bin")
		bestUDP = []string{
			"--dpi-desync=fake",
			"--dpi-desync-repeats=6",
			"--dpi-desync-fake-quic=" + fakeQuic,
		}
	}

	id := strings.TrimSuffix(fileName, filepath.Ext(fileName))
	lowerID := strings.ToLower(strings.TrimSpace(id))
	prio := 100
	quick := false
	if p, ok := quickTierPriority[lowerID]; ok {
		prio = p
		quick = true
	}

	needsTS := false
	for _, a := range bestTCP {
		if strings.Contains(strings.ToLower(a), "fooling=ts") || strings.Contains(strings.ToLower(a), ",ts") {
			needsTS = true
			break
		}
	}

	return ZapretStrategyPreset{
		ID:              id,
		Name:            friendlyPresetName(id),
		FileName:        fileName,
		QuickTier:       quick,
		Priority:        prio,
		NeedsTimestamps: needsTS,
		Summary:         summarizeDesyncArgs(bestTCP),
		TCPDesyncArgs:   bestTCP,
		UDPDesyncArgs:   bestUDP,
	}, true
}

// WinwsBuildOptions controls optional extra profiles (such as Discord UDP voice and discord.media TCP ports).
type WinwsBuildOptions struct {
	BinDir             string
	EnableDiscordVoice bool
}

// BuildIsolatedWinwsArgs constructs strictly scoped winws.exe command-line arguments
// bound exclusively to the physical uplink adapter (--wf-iface) with SNC exclusions.
func BuildIsolatedWinwsArgs(
	preset *ZapretStrategyPreset,
	customArgs string,
	physIfIndex int,
	hostlistPath string,
	excludeHostlistPath string,
	excludeIpsetPath string,
) ([]string, bool, error) {
	return BuildIsolatedWinwsArgsWithOptions(preset, customArgs, physIfIndex, hostlistPath, excludeHostlistPath, excludeIpsetPath, WinwsBuildOptions{})
}

// BuildIsolatedWinwsArgsWithOptions constructs strictly scoped winws.exe arguments with optional Discord Voice UDP/TCP support.
func BuildIsolatedWinwsArgsWithOptions(
	preset *ZapretStrategyPreset,
	customArgs string,
	physIfIndex int,
	hostlistPath string,
	excludeHostlistPath string,
	excludeIpsetPath string,
	opts WinwsBuildOptions,
) ([]string, bool, error) {
	if physIfIndex <= 0 {
		return nil, false, errors.New("invalid physical uplink interface index for winws")
	}

	if trimmed := strings.TrimSpace(customArgs); trimmed != "" {
		tokens := splitBatchArgs(trimmed)
		if len(tokens) == 0 {
			return nil, false, errors.New("empty custom winws args")
		}
		hasWfIface := false
		hasWfL3 := false
		needsTS := false
		for _, t := range tokens {
			lt := strings.ToLower(t)
			if strings.HasPrefix(lt, "--wf-iface=") {
				hasWfIface = true
			}
			if strings.HasPrefix(lt, "--wf-l3=") {
				hasWfL3 = true
			}
			if strings.Contains(lt, "fooling=ts") {
				needsTS = true
			}
		}
		var out []string
		if !hasWfIface {
			out = append(out, fmt.Sprintf("--wf-iface=%d", physIfIndex))
		}
		if !hasWfL3 {
			out = append(out, "--wf-l3=ipv4")
		}
		out = append(out, tokens...)
		return out, needsTS, nil
	}

	if preset == nil || len(preset.TCPDesyncArgs) == 0 {
		return nil, false, errors.New("zapret strategy preset is required")
	}

	wfTCP := "--wf-tcp=80,443"
	wfUDP := "--wf-udp=443"
	if opts.EnableDiscordVoice {
		wfTCP = "--wf-tcp=80,443,2053,2083,2087,2096,8443"
		wfUDP = "--wf-udp=443,19294-19344,50000-50100"
	}

	args := []string{
		fmt.Sprintf("--wf-iface=%d", physIfIndex),
		"--wf-l3=ipv4",
		wfTCP,
		wfUDP,
	}

	scopeArgs := func() []string {
		var s []string
		if strings.TrimSpace(hostlistPath) != "" {
			s = append(s, "--hostlist="+hostlistPath)
		}
		if strings.TrimSpace(excludeHostlistPath) != "" {
			s = append(s, "--hostlist-exclude="+excludeHostlistPath)
		}
		if strings.TrimSpace(excludeIpsetPath) != "" {
			s = append(s, "--ipset-exclude="+excludeIpsetPath)
		}
		return s
	}

	if len(preset.UDPDesyncArgs) > 0 {
		args = append(args, "--filter-udp=443")
		args = append(args, scopeArgs()...)
		args = append(args, preset.UDPDesyncArgs...)
		args = append(args, "--new")
	}

	if opts.EnableDiscordVoice {
		// Discord Voice / STUN UDP desync (scoped by --ipset-exclude + --wf-iface).
		args = append(args, "--filter-udp=19294-19344,50000-50100", "--filter-l7=discord,stun")
		if strings.TrimSpace(excludeIpsetPath) != "" {
			args = append(args, "--ipset-exclude="+excludeIpsetPath)
		}
		args = append(args, "--dpi-desync=fake", "--dpi-desync-repeats=6")
		if opts.BinDir != "" {
			discBin := filepath.Join(opts.BinDir, "ACTIVE_DISCORD_UDP.bin")
			if _, err := os.Stat(discBin); err == nil {
				args = append(args, "--dpi-desync-fake-discord="+discBin, "--dpi-desync-fake-stun="+discBin)
			}
		}
		args = append(args, "--new")

		// Discord Voice/Media WebSocket TLS ports (discord.media).
		args = append(args, "--filter-tcp=2053,2083,2087,2096,8443", "--hostlist-domains=discord.media")
		if strings.TrimSpace(excludeIpsetPath) != "" {
			args = append(args, "--ipset-exclude="+excludeIpsetPath)
		}
		args = append(args, preset.TCPDesyncArgs...)
		args = append(args, "--new")
	}

	args = append(args, "--filter-tcp=80,443")
	args = append(args, scopeArgs()...)
	args = append(args, preset.TCPDesyncArgs...)

	return args, preset.NeedsTimestamps, nil
}

func extractWinwsCommandLine(content string) string {
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	var merged strings.Builder
	capturing := false
	for _, rawLine := range lines {
		line := strings.TrimSpace(rawLine)
		if !capturing {
			idx := strings.Index(strings.ToLower(line), "winws.exe")
			if idx < 0 {
				continue
			}
			rest := line[idx+len("winws.exe"):]
			rest = strings.TrimLeft(rest, `"' `)
			capturing = true
			line = rest
		}
		cont := strings.HasSuffix(line, "^")
		if cont {
			line = strings.TrimSpace(strings.TrimSuffix(line, "^"))
		}
		if line != "" {
			if merged.Len() > 0 {
				merged.WriteByte(' ')
			}
			merged.WriteString(line)
		}
		if !cont {
			break
		}
	}
	return strings.TrimSpace(merged.String())
}

func splitBatchArgs(s string) []string {
	var out []string
	var cur strings.Builder
	inQuote := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch == '"' {
			inQuote = !inQuote
			continue
		}
		if !inQuote && (ch == ' ' || ch == '\t') {
			if cur.Len() > 0 {
				out = append(out, cur.String())
				cur.Reset()
			}
			continue
		}
		cur.WriteByte(ch)
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

func isDesyncArg(lt string) bool {
	return strings.HasPrefix(lt, "--dpi-desync") ||
		strings.HasPrefix(lt, "--ip-id=") ||
		strings.HasPrefix(lt, "--orig-") ||
		strings.HasPrefix(lt, "--dup") ||
		strings.HasPrefix(lt, "--wssize") ||
		strings.HasPrefix(lt, "--hostcase") ||
		strings.HasPrefix(lt, "--hostspell") ||
		strings.HasPrefix(lt, "--hostdot") ||
		strings.HasPrefix(lt, "--hosttab") ||
		strings.HasPrefix(lt, "--hostnospace") ||
		strings.HasPrefix(lt, "--domcase") ||
		strings.HasPrefix(lt, "--methodeol") ||
		strings.HasPrefix(lt, "--unix-eol")
}

func friendlyPresetName(id string) string {
	trimmed := strings.TrimSpace(id)
	if strings.EqualFold(trimmed, "general") {
		return "general (Базовая)"
	}
	if strings.HasPrefix(strings.ToLower(trimmed), "general (") && strings.HasSuffix(trimmed, ")") {
		inner := trimmed[len("general (") : len(trimmed)-1]
		return inner
	}
	return trimmed
}

func summarizeDesyncArgs(args []string) string {
	var method, fooling, seqovl, repeats string
	for _, a := range args {
		la := strings.ToLower(a)
		switch {
		case strings.HasPrefix(la, "--dpi-desync="):
			method = strings.TrimPrefix(a, "--dpi-desync=")
		case strings.HasPrefix(la, "--dpi-desync-fooling="):
			fooling = strings.TrimPrefix(a, "--dpi-desync-fooling=")
		case strings.HasPrefix(la, "--dpi-desync-split-seqovl="):
			seqovl = "seqovl=" + strings.TrimPrefix(a, "--dpi-desync-split-seqovl=")
		case strings.HasPrefix(la, "--dpi-desync-repeats="):
			repeats = "x" + strings.TrimPrefix(a, "--dpi-desync-repeats=")
		}
	}
	var parts []string
	if method != "" {
		parts = append(parts, method)
	}
	if seqovl != "" {
		parts = append(parts, seqovl)
	}
	if fooling != "" {
		parts = append(parts, fooling)
	}
	if repeats != "" {
		parts = append(parts, repeats)
	}
	if len(parts) == 0 {
		return "custom desync"
	}
	return strings.Join(parts, " · ")
}

func naturalSortKey(s string) string {
	return numPadRe.ReplaceAllStringFunc(strings.ToLower(s), func(num string) string {
		n, err := strconv.Atoi(num)
		if err != nil {
			return num
		}
		return fmt.Sprintf("%08d", n)
	})
}
