package core

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strings"
	"unicode"
)

const (
	BuiltInWhitelistGroupID  = "ru-whitelist"
	BuiltInDPIYouTubeGroupID = "dpi-youtube"
	BuiltInDPIDiscordGroupID = "dpi-discord"
)

// DomainRule binds a normalized DNS suffix (TLD/zone or hostname) to a routing target:
// "direct", "pool1", "pool2", "pool3", or "pool4".
type DomainRule struct {
	Pattern string `json:"pattern"`
	Display string `json:"display"`
	Target  string `json:"target"`
}

// DomainGroup binds a named list of domains (e.g. Russian Mintsifry whitelist + CDNs or custom lists)
// to a chosen pool or DIRECT without colliding with point site overrides.
type DomainGroup struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	BuiltIn     bool     `json:"built_in,omitempty"`
	Enabled     bool     `json:"enabled"`
	Target      string   `json:"target"`
	Domains     []string `json:"domains"`
}

// DomainRoutingConfig controls automatic domain-zone routing, domain groups, and per-site exceptions.
// Priority: 1) SiteRules -> 2) Enabled Groups -> 3) ZoneRules -> 4) DefaultTarget ("pool1").
type DomainRoutingConfig struct {
	Enabled       bool          `json:"enabled"`
	DefaultTarget string        `json:"default_target"`
	ZoneRules     []DomainRule  `json:"zone_rules"`
	SiteRules     []DomainRule  `json:"site_rules"`
	Groups        []DomainGroup `json:"groups,omitempty"`
}

// DomainRuleMutationResult describes the outcome of adding/updating/moving a zone or site rule.
type DomainRuleMutationResult struct {
	Action         string `json:"action"` // added | moved | returned_to_default | already_default | returned_to_zone | already_matches_zone
	Pattern        string `json:"pattern"`
	Display        string `json:"display"`
	Target         string `json:"target"`
	PreviousTarget string `json:"previous_target,omitempty"`
	Message        string `json:"message"`
}

// DomainMatchResult describes how a given hostname would be routed by current rules.
type DomainMatchResult struct {
	Host        string `json:"host"`
	Normalized  string `json:"normalized"`
	Target      string `json:"target"`
	MatchedBy   string `json:"matched_by"` // site | group | zone | default | invalid
	RuleDisplay string `json:"rule_display"`
}

// PoolRelayPort returns the loopback SOCKS5 relay port assigned to VPN pool slot (0..3).
func PoolRelayPort(slot int) uint16 {
	if slot < 0 {
		slot = 0
	}
	return uint16(10811 + slot)
}

var defaultRussianWhitelistRaw = []string{
	// Госсектор
	"gosuslugi.ru", "gov.ru", "kremlin.ru", "nalog.gov.ru", "cbr.ru", "pochta.ru",
	"честныйзнак.рф", "объясняем.рф",
	// VK / Mail / Дзен / MAX + не-.ru CDN
	"vk.com", "vk.me", "vk.cc", "vkvideo.ru", "userapi.com", "vk-cdn.net", "vk-portal.net", "mycdn.me",
	"ok.ru", "ok.me", "mail.ru", "dzen.ru", "rustore.ru", "max.ru", "oneme.ru", "vkplay.ru",
	// Яндекс + CDN
	"yandex.ru", "ya.ru", "yandex.net", "yastatic.net", "yandex.com", "ya.cc", "kinopoisk.ru", "ruwiki.ru",
	// Финансы и банки
	"nspk.ru", "privetmir.ru", "finuslugi.ru", "moex.com",
	"sberbank.ru", "sberbank.com", "vtb.ru", "alfabank.ru", "alfabank.com",
	"tbank.ru", "gazprombank.ru", "psbank.ru", "sovcombank.ru",
	// Маркетплейсы и ритейл
	"ozon.ru", "ozonusercontent.com", "wildberries.ru", "wb.ru", "wbbasket.ru", "wbstatic.net",
	"megamarket.ru", "avito.ru", "avito.st", "5ka.ru", "perekrestok.ru", "magnit.ru",
	"lenta.com", "samokat.ru", "kuper.ru", "dns-shop.ru", "detmir.ru",
	// Транспорт и карты
	"rzd.ru", "aeroflot.ru", "pobeda.aero", "s7.ru", "tutu.ru", "2gis.ru", "2gis.com", "citydrive.ru", "taximaxim.ru",
	// Медиа и онлайн-кинотеатры
	"rutube.ru", "ivi.ru", "ivi.tv", "okko.tv", "premier.one", "1tv.ru", "ntv.ru", "ria.ru", "tass.ru", "rbc.ru", "kommersant.ru", "kp.ru",
	// Работа, ЭЦП, игры и операторы РФ
	"kontur.ru", "sbis.ru", "tensor.ru", "cryptopro.ru", "1c.ru", "r7-office.ru", "myoffice.ru", "mts-link.ru", "webinar.ru", "lesta.ru", "tanki.su",
	"mts.ru", "megafon.ru", "beeline.ru", "t2.ru", "tele2.ru", "rt.ru", "yota.ru", "hh.ru", "medsi.ru", "добро.рф", "lizaalert.org",
}

// DefaultRussianWhitelistGroup builds the built-in group covering key Russian "white list" services
// and their non-.ru CDN/companion domains so a browser inside pool1 reaches them via DIRECT cleanly.
func DefaultRussianWhitelistGroup() DomainGroup {
	domains, _ := ParseDomainListText(strings.Join(defaultRussianWhitelistRaw, "\n"))
	return DomainGroup{
		ID:          BuiltInWhitelistGroupID,
		Name:        "Белый список РФ (Минцифры + CDN)",
		Description: "Госуслуги, банки, маркетплейсы, VK, Яндекс, транспорт, медиа и их не-.ru CDN-домены",
		BuiltIn:     true,
		Enabled:     true,
		Target:      "direct",
		Domains:     domains,
	}
}

var defaultDPIYouTubeRaw = []string{
	// Основные домены YouTube (Web, Mobile, Music, Studio, TV, Kids, Gaming)
	"youtube.com", "youtu.be", "yt.be", "youtubekids.com", "youtube-nocookie.com",
	"withyoutube.com", "youtubeeducation.com", "youtubegaming.com",
	// Видеопотоки, превью, аватары и CDN (googlevideo / ytimg / ggpht / googleusercontent)
	"googlevideo.com", "ytimg.com", "ytimg.l.google.com",
	"yt3.ggpht.com", "yt4.ggpht.com", "yt3.googleusercontent.com", "lh3.googleusercontent.com",
	// Внутренний API плеера, защита botguard и загрузка видео
	"youtubei.googleapis.com", "youtube.googleapis.com", "youtubeembeddedplayer.googleapis.com",
	"jnn-pa.googleapis.com", "youtube-ui.l.google.com", "wide-youtube.l.google.com",
	"yt-video-upload.l.google.com",
	// Ресурсы плеера и шрифты
	"www.gstatic.com", "fonts.gstatic.com", "fonts.googleapis.com", "play.google.com",
}

var defaultDPIDiscordRaw = []string{
	// Основные домены веб-клиента, приглашений, API и статуса
	"discord.com", "discord.gg", "discord.co", "discord.app", "dis.gd",
	"discord.new", "discord.store", "discord.design", "discord.dev",
	"discord.gift", "discord.gifts", "discord.status", "discordstatus.com",
	"discordmerch.com",
	// Медиа, вложения, CDN, обновления клиента и голосовые серверы (WebRTC / Voice)
	"discord.media", "discordapp.com", "discordapp.net", "discordcdn.com",
	"discord-attachments-uploads-prd.storage.googleapis.com",
	// Встроенные активности и игры Discord
	"discord-activities.com", "discordactivities.com", "discordpartygames.com",
	"discordsays.com", "discordsez.com",
}

// DefaultDPIYouTubeGroup builds the built-in YouTube preset for the parallel DPI-Direct (Zapret) pool.
func DefaultDPIYouTubeGroup() DomainGroup {
	domains, _ := ParseDomainListText(strings.Join(defaultDPIYouTubeRaw, "\n"))
	return DomainGroup{
		ID:          BuiltInDPIYouTubeGroupID,
		Name:        "YouTube (видео, медиа и CDN)",
		Description: "YouTube, YouTube Music, googlevideo, превью ytimg, аватары ggpht и API плеера (при выключенном DPI-Direct безопасно идёт через VPN)",
		BuiltIn:     true,
		Enabled:     true,
		Target:      TargetDPIDirect,
		Domains:     domains,
	}
}

// DefaultDPIDiscordGroup builds the built-in Discord preset for the parallel DPI-Direct (Zapret) pool.
func DefaultDPIDiscordGroup() DomainGroup {
	domains, _ := ParseDomainListText(strings.Join(defaultDPIDiscordRaw, "\n"))
	return DomainGroup{
		ID:          BuiltInDPIDiscordGroupID,
		Name:        "Discord (чат, медиа и голос)",
		Description: "Discord, CDN, вложения, обновления, голосовые серверы discord.media и UDP-голос (при выключенном DPI-Direct безопасно идёт через VPN)",
		BuiltIn:     true,
		Enabled:     true,
		Target:      TargetDPIDirect,
		Domains:     domains,
	}
}

// DefaultDomainRouting returns the standard preset:
// .ru, .рф (xn--p1ai), localhost + Белый список РФ -> DIRECT;
// YouTube + Discord -> DPI-Direct (fallback to pool1 when Zapret is OFF);
// all other domains -> pool1 by default.
func DefaultDomainRouting() *DomainRoutingConfig {
	return &DomainRoutingConfig{
		Enabled:       true,
		DefaultTarget: "pool1",
		ZoneRules: []DomainRule{
			{Pattern: "localhost", Display: "localhost", Target: "direct"},
			{Pattern: "xn--p1ai", Display: ".рф", Target: "direct"},
			{Pattern: "ru", Display: ".ru", Target: "direct"},
		},
		SiteRules: []DomainRule{},
		Groups: []DomainGroup{
			DefaultRussianWhitelistGroup(),
			DefaultDPIYouTubeGroup(),
			DefaultDPIDiscordGroup(),
		},
	}
}

// EnsureBuiltInGroups guarantees that built-in preset groups exist when migrating older configs.
func (c *DomainRoutingConfig) EnsureBuiltInGroups() {
	if c == nil {
		return
	}
	has := make(map[string]bool, len(c.Groups))
	for _, g := range c.Groups {
		has[strings.ToLower(strings.TrimSpace(g.ID))] = true
	}
	if !has[BuiltInWhitelistGroupID] {
		c.Groups = append([]DomainGroup{DefaultRussianWhitelistGroup()}, c.Groups...)
	}
	if !has[BuiltInDPIYouTubeGroupID] {
		c.Groups = append(c.Groups, DefaultDPIYouTubeGroup())
	}
	if !has[BuiltInDPIDiscordGroupID] {
		c.Groups = append(c.Groups, DefaultDPIDiscordGroup())
	}
}

// NormalizeDefaults ensures valid defaults, deduplicates by pattern (last wins), and sorts rules
// from longest pattern to shortest for predictable longest-suffix priority.
func (c *DomainRoutingConfig) NormalizeDefaults() {
	if c == nil {
		return
	}
	def := strings.ToLower(strings.TrimSpace(c.DefaultTarget))
	if def == "" {
		def = "pool1"
	}
	c.DefaultTarget = def
	c.ZoneRules = dedupeAndSortRules(c.ZoneRules)
	c.SiteRules = dedupeAndSortRules(c.SiteRules)
	if len(c.Groups) > 0 {
		seenG := make(map[string]bool, len(c.Groups))
		cleanG := make([]DomainGroup, 0, len(c.Groups))
		for _, g := range c.Groups {
			gid := strings.ToLower(strings.TrimSpace(g.ID))
			if gid == "" || seenG[gid] {
				continue
			}
			seenG[gid] = true
			tgt := strings.ToLower(strings.TrimSpace(g.Target))
			if tgt == "" {
				tgt = "direct"
			}
			g.ID = gid
			g.Target = tgt
			g.Domains = normalizeAndSortDomainSlice(g.Domains)
			cleanG = append(cleanG, g)
		}
		c.Groups = cleanG
	}
}

// HasDirectRules reports whether domain routing can direct any domain/group/site out of a VPN pool directly
// (either regular DIRECT or parallel DPI-Direct via Zapret).
func (c *DomainRoutingConfig) HasDirectRules() bool {
	if c == nil || !c.Enabled {
		return false
	}
	isDirectLike := func(t string) bool {
		lt := strings.ToLower(strings.TrimSpace(t))
		return lt == "direct" || lt == TargetDPIDirect
	}
	if isDirectLike(c.DefaultTarget) {
		return true
	}
	for _, r := range c.ZoneRules {
		if isDirectLike(r.Target) {
			return true
		}
	}
	for _, r := range c.SiteRules {
		if isDirectLike(r.Target) {
			return true
		}
	}
	for _, g := range c.Groups {
		if g.Enabled && len(g.Domains) > 0 && isDirectLike(g.Target) {
			return true
		}
	}
	return false
}

// CollectDomainsForTarget returns all normalized domains/zones/group entries routed to target (e.g. "dpi-direct" or "direct").
func (c *DomainRoutingConfig) CollectDomainsForTarget(target string) []string {
	if c == nil || !c.Enabled {
		return nil
	}
	want := strings.ToLower(strings.TrimSpace(target))
	if want == "" {
		return nil
	}
	cCopy := *c
	cCopy.NormalizeDefaults()
	seen := make(map[string]bool)
	add := func(s string) {
		t := strings.ToLower(strings.TrimSpace(s))
		if t != "" && t != "localhost" {
			seen[t] = true
		}
	}
	for _, r := range cCopy.SiteRules {
		if r.Target == want {
			add(r.Pattern)
		}
	}
	for _, g := range cCopy.Groups {
		if g.Enabled && g.Target == want {
			for _, d := range g.Domains {
				add(d)
			}
		}
	}
	for _, r := range cCopy.ZoneRules {
		if r.Target == want {
			add(r.Pattern)
		}
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// IsPoolTargeted reports whether domain routing directs at least one zone, group, site, or default route to poolID.
func (c *DomainRoutingConfig) IsPoolTargeted(poolID string) bool {
	if c == nil || !c.Enabled {
		return false
	}
	want := strings.ToLower(strings.TrimSpace(poolID))
	if want == "" {
		return false
	}
	if strings.ToLower(strings.TrimSpace(c.DefaultTarget)) == want {
		return true
	}
	for _, r := range c.ZoneRules {
		if strings.ToLower(strings.TrimSpace(r.Target)) == want {
			return true
		}
	}
	for _, r := range c.SiteRules {
		if strings.ToLower(strings.TrimSpace(r.Target)) == want {
			return true
		}
	}
	for _, g := range c.Groups {
		if g.Enabled && len(g.Domains) > 0 && strings.ToLower(strings.TrimSpace(g.Target)) == want {
			return true
		}
	}
	return false
}

// Resolve calculates the effective pool target for a hostname or URL:
// 1. Longest matching SiteRule; 2. Longest matching enabled Group; 3. Longest matching ZoneRule; 4. DefaultTarget.
func (c *DomainRoutingConfig) Resolve(rawHost string) DomainMatchResult {
	res := DomainMatchResult{
		Host:      strings.TrimSpace(rawHost),
		MatchedBy: "invalid",
	}
	if c == nil {
		res.Target = "pool1"
		res.MatchedBy = "default"
		res.RuleDisplay = "* (по умолчанию)"
		return res
	}
	c.NormalizeDefaults()
	norm, _, err := normalizeHostTokens(rawHost, true)
	if err != nil {
		res.Target = c.DefaultTarget
		res.RuleDisplay = err.Error()
		return res
	}
	res.Normalized = norm
	for _, r := range c.SiteRules {
		if domainMatchesSuffix(norm, r.Pattern) {
			res.Target = r.Target
			res.MatchedBy = "site"
			res.RuleDisplay = r.Display
			return res
		}
	}
	bestLen := 0
	var bestGroup *DomainGroup
	var bestDom string
	for i := range c.Groups {
		g := &c.Groups[i]
		if !g.Enabled {
			continue
		}
		for _, d := range g.Domains {
			if domainMatchesSuffix(norm, d) && len(d) > bestLen {
				bestLen = len(d)
				bestGroup = g
				bestDom = d
			}
		}
	}
	if bestGroup != nil {
		res.Target = bestGroup.Target
		res.MatchedBy = "group"
		res.RuleDisplay = fmt.Sprintf("%s (%s)", bestGroup.Name, bestDom)
		return res
	}
	for _, r := range c.ZoneRules {
		if domainMatchesSuffix(norm, r.Pattern) {
			res.Target = r.Target
			res.MatchedBy = "zone"
			res.RuleDisplay = r.Display
			return res
		}
	}
	res.Target = c.DefaultTarget
	res.MatchedBy = "default"
	res.RuleDisplay = "* (по умолчанию)"
	return res
}

// UpsertZoneRule assigns or moves a domain zone (e.g. ".ru", "рф", ".com", ".co.uk") to target
// without leaving duplicate entries. Moving a zone back to DefaultTarget clears its override cleanly.
func (c *DomainRoutingConfig) UpsertZoneRule(rawZone, target string, validPools []string) (DomainRuleMutationResult, error) {
	if c == nil {
		return DomainRuleMutationResult{}, errors.New("nil domain routing config")
	}
	c.NormalizeDefaults()
	nt, err := normalizeRuleTarget(target, validPools)
	if err != nil {
		return DomainRuleMutationResult{}, err
	}
	pattern, display, err := NormalizeZoneInput(rawZone)
	if err != nil {
		return DomainRuleMutationResult{}, err
	}

	var prevTarget string
	kept := make([]DomainRule, 0, len(c.ZoneRules))
	for _, r := range c.ZoneRules {
		if r.Pattern == pattern {
			prevTarget = r.Target
			continue
		}
		kept = append(kept, r)
	}
	c.ZoneRules = kept

	if nt == c.DefaultTarget {
		c.ZoneRules = dedupeAndSortRules(c.ZoneRules)
		if prevTarget != "" && prevTarget != nt {
			return DomainRuleMutationResult{
				Action:         "returned_to_default",
				Pattern:        pattern,
				Display:        display,
				Target:         nt,
				PreviousTarget: prevTarget,
				Message:        fmt.Sprintf("Зона %s перенесена из %s обратно в %s (по умолчанию).", display, prevTarget, nt),
			}, nil
		}
		return DomainRuleMutationResult{
			Action:  "already_default",
			Pattern: pattern,
			Display: display,
			Target:  nt,
			Message: fmt.Sprintf("Зона %s уже относится к %s по умолчанию — дублирующее правило не требуется.", display, nt),
		}, nil
	}

	c.ZoneRules = append(c.ZoneRules, DomainRule{Pattern: pattern, Display: display, Target: nt})
	c.ZoneRules = dedupeAndSortRules(c.ZoneRules)

	if prevTarget != "" && prevTarget != nt {
		return DomainRuleMutationResult{
			Action:         "moved",
			Pattern:        pattern,
			Display:        display,
			Target:         nt,
			PreviousTarget: prevTarget,
			Message:        fmt.Sprintf("Зона %s перенесена из %s в %s без дублирования.", display, prevTarget, nt),
		}, nil
	}
	return DomainRuleMutationResult{
		Action:  "added",
		Pattern: pattern,
		Display: display,
		Target:  nt,
		Message: fmt.Sprintf("Зона %s назначена в %s.", display, nt),
	}, nil
}

// UpsertSiteRule assigns or moves a site exception without creating collisions or redundant rules.
func (c *DomainRoutingConfig) UpsertSiteRule(rawSite, target string, validPools []string) (DomainRuleMutationResult, error) {
	if c == nil {
		return DomainRuleMutationResult{}, errors.New("nil domain routing config")
	}
	c.NormalizeDefaults()
	nt, err := normalizeRuleTarget(target, validPools)
	if err != nil {
		return DomainRuleMutationResult{}, err
	}
	pattern, display, err := NormalizeSiteInput(rawSite)
	if err != nil {
		return DomainRuleMutationResult{}, err
	}

	var prevTarget string
	kept := make([]DomainRule, 0, len(c.SiteRules))
	for _, r := range c.SiteRules {
		if r.Pattern == pattern {
			prevTarget = r.Target
			continue
		}
		kept = append(kept, r)
	}
	c.SiteRules = kept

	inherited := c.Resolve(pattern)
	if inherited.Target == nt {
		c.SiteRules = dedupeAndSortRules(c.SiteRules)
		if prevTarget != "" && prevTarget != nt {
			return DomainRuleMutationResult{
				Action:         "returned_to_zone",
				Pattern:        pattern,
				Display:        display,
				Target:         nt,
				PreviousTarget: prevTarget,
				Message:        fmt.Sprintf("Сайт %s возвращён к правилу %s (%s) без дублирования.", display, inherited.RuleDisplay, nt),
			}, nil
		}
		return DomainRuleMutationResult{
			Action:  "already_matches_zone",
			Pattern: pattern,
			Display: display,
			Target:  nt,
			Message: fmt.Sprintf("Сайт %s уже направляется в %s по правилу %s — лишнее исключение не создано.", display, nt, inherited.RuleDisplay),
		}, nil
	}

	c.SiteRules = append(c.SiteRules, DomainRule{Pattern: pattern, Display: display, Target: nt})
	c.SiteRules = dedupeAndSortRules(c.SiteRules)

	if prevTarget != "" && prevTarget != nt {
		return DomainRuleMutationResult{
			Action:         "moved",
			Pattern:        pattern,
			Display:        display,
			Target:         nt,
			PreviousTarget: prevTarget,
			Message:        fmt.Sprintf("Исключение %s перенесено из %s в %s.", display, prevTarget, nt),
		}, nil
	}
	return DomainRuleMutationResult{
		Action:  "added",
		Pattern: pattern,
		Display: display,
		Target:  nt,
		Message: fmt.Sprintf("Исключение %s добавлено в %s.", display, nt),
	}, nil
}

// DeleteZoneRule removes an explicit zone rule by normalized pattern.
func (c *DomainRoutingConfig) DeleteZoneRule(pattern string) bool {
	if c == nil {
		return false
	}
	norm, _, err := NormalizeZoneInput(pattern)
	if err != nil {
		norm = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(pattern), "."))
	}
	before := len(c.ZoneRules)
	out := make([]DomainRule, 0, len(c.ZoneRules))
	for _, r := range c.ZoneRules {
		if r.Pattern != norm {
			out = append(out, r)
		}
	}
	c.ZoneRules = out
	return len(out) != before
}

// DeleteSiteRule removes an explicit site exception by normalized pattern.
func (c *DomainRoutingConfig) DeleteSiteRule(pattern string) bool {
	if c == nil {
		return false
	}
	norm, _, err := NormalizeSiteInput(pattern)
	if err != nil {
		norm = strings.ToLower(strings.TrimSpace(pattern))
	}
	before := len(c.SiteRules)
	out := make([]DomainRule, 0, len(c.SiteRules))
	for _, r := range c.SiteRules {
		if r.Pattern != norm {
			out = append(out, r)
		}
	}
	c.SiteRules = out
	return len(out) != before
}

// PurgePool removes all zone and site rules referencing a deleted VPN pool so they cleanly revert to default.
func (c *DomainRoutingConfig) PurgePool(poolID string) {
	if c == nil {
		return
	}
	want := strings.ToLower(strings.TrimSpace(poolID))
	if want == "" {
		return
	}
	filter := func(in []DomainRule) []DomainRule {
		out := make([]DomainRule, 0, len(in))
		for _, r := range in {
			if strings.ToLower(strings.TrimSpace(r.Target)) != want {
				out = append(out, r)
			}
		}
		return out
	}
	c.ZoneRules = filter(c.ZoneRules)
	c.SiteRules = filter(c.SiteRules)
	builtInReverted := false
	for i := range c.Groups {
		if strings.ToLower(strings.TrimSpace(c.Groups[i].Target)) == want {
			if c.Groups[i].BuiltIn && strings.EqualFold(c.Groups[i].ID, BuiltInWhitelistGroupID) {
				c.Groups[i].Target = "direct"
				c.Groups[i].Enabled = true
				builtInReverted = true
			} else {
				c.Groups[i].Target = "pool1"
				c.Groups[i].Enabled = false
			}
		}
	}
	if builtInReverted {
		_, _ = c.UpsertZoneRule(".ru", "direct", []string{"pool1"})
		_, _ = c.UpsertZoneRule(".рф", "direct", []string{"pool1"})
	}
	if strings.ToLower(strings.TrimSpace(c.DefaultTarget)) == want {
		c.DefaultTarget = "pool1"
	}
}

// WhitelistTarget returns the effective target for the built-in Russian White List:
// "direct" (default), "pool1".."pool4", or "disabled" when domain routing is disabled.
func (c *DomainRoutingConfig) WhitelistTarget() string {
	if c == nil || !c.Enabled {
		return "disabled"
	}
	for _, g := range c.Groups {
		if strings.EqualFold(strings.TrimSpace(g.ID), BuiltInWhitelistGroupID) {
			if g.Enabled {
				t := strings.ToLower(strings.TrimSpace(g.Target))
				if t != "" {
					return t
				}
				return "direct"
			}
			break
		}
	}
	for _, r := range c.ZoneRules {
		if r.Pattern == "ru" {
			return strings.ToLower(strings.TrimSpace(r.Target))
		}
	}
	if def := strings.ToLower(strings.TrimSpace(c.DefaultTarget)); def != "" {
		return def
	}
	return "pool1"
}

// SetWhitelistTarget routes the built-in Russian White List (ru-whitelist group + .ru / .рф zones)
// either to "direct" (default bypass at startup) or into a chosen VPN pool ("pool1".."pool4"),
// while keeping localhost strictly in "direct".
func (c *DomainRoutingConfig) SetWhitelistTarget(target string, validPools []string) error {
	if c == nil {
		return errors.New("nil domain routing config")
	}
	c.EnsureBuiltInGroups()
	c.NormalizeDefaults()
	nt, err := normalizeRuleTarget(target, validPools)
	if err != nil {
		return err
	}
	c.Enabled = true
	if err := c.SetGroupEnabled(BuiltInWhitelistGroupID, true); err != nil {
		return err
	}
	if err := c.SetGroupTarget(BuiltInWhitelistGroupID, nt, validPools); err != nil {
		return err
	}
	if _, err := c.UpsertZoneRule(".ru", nt, validPools); err != nil {
		return err
	}
	if _, err := c.UpsertZoneRule(".рф", nt, validPools); err != nil {
		return err
	}
	_, _ = c.UpsertZoneRule("localhost", "direct", validPools)
	c.NormalizeDefaults()
	return nil
}

// ParseDomainListText parses newline/comma/semicolon-separated domain entries (ignoring # comments),
// returning deduplicated normalized Punycode domain patterns sorted longest-first, plus skipped count.
func ParseDomainListText(raw string) ([]string, int) {
	seen := make(map[string]bool)
	skipped := 0
	for _, line := range strings.Split(raw, "\n") {
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = line[:idx]
		}
		for _, tok := range strings.FieldsFunc(line, func(r rune) bool {
			return r == ',' || r == ';' || r == ' ' || r == '\t' || r == '\r'
		}) {
			pat, _, err := NormalizeSiteInput(tok)
			if err != nil {
				skipped++
				continue
			}
			seen[pat] = true
		}
	}
	out := make([]string, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool {
		if len(out[i]) != len(out[j]) {
			return len(out[i]) > len(out[j])
		}
		return out[i] < out[j]
	})
	return out, skipped
}

func normalizeAndSortDomainSlice(in []string) []string {
	parsed, _ := ParseDomainListText(strings.Join(in, "\n"))
	return parsed
}

// UpsertGroup creates or updates a domain group cleanly (rejecting invalid targets or empty names).
func (c *DomainRoutingConfig) UpsertGroup(id, name, description, target string, enabled bool, rawDomainsText string, validPools []string) (DomainGroup, error) {
	if c == nil {
		return DomainGroup{}, errors.New("nil domain routing config")
	}
	c.NormalizeDefaults()
	nt, err := normalizeRuleTarget(target, validPools)
	if err != nil {
		return DomainGroup{}, err
	}
	cleanName := strings.TrimSpace(name)
	if cleanName == "" {
		return DomainGroup{}, errors.New("укажите название группы доменов")
	}
	domains, _ := ParseDomainListText(rawDomainsText)
	if len(domains) == 0 {
		return DomainGroup{}, errors.New("список корректных доменов группы пуст")
	}
	gid := strings.ToLower(strings.TrimSpace(id))
	if gid == "" {
		gid = slugifyGroupID(cleanName, c.Groups)
	}
	for i := range c.Groups {
		if strings.EqualFold(c.Groups[i].ID, gid) {
			c.Groups[i].Name = cleanName
			c.Groups[i].Description = strings.TrimSpace(description)
			c.Groups[i].Target = nt
			c.Groups[i].Enabled = enabled
			c.Groups[i].Domains = domains
			c.NormalizeDefaults()
			return c.Groups[i], nil
		}
	}
	g := DomainGroup{
		ID:          gid,
		Name:        cleanName,
		Description: strings.TrimSpace(description),
		Enabled:     enabled,
		Target:      nt,
		Domains:     domains,
	}
	c.Groups = append(c.Groups, g)
	c.NormalizeDefaults()
	return g, nil
}

func slugifyGroupID(name string, existing []DomainGroup) string {
	var b strings.Builder
	b.WriteString("grp-")
	for _, r := range strings.ToLower(name) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else if r == ' ' || r == '-' || r == '_' {
			if b.Len() > 4 {
				b.WriteByte('-')
			}
		}
	}
	base := strings.TrimRight(b.String(), "-")
	if base == "grp" || len(base) < 5 {
		base = "grp-custom"
	}
	exists := func(cand string) bool {
		for _, g := range existing {
			if strings.EqualFold(g.ID, cand) {
				return true
			}
		}
		return false
	}
	if !exists(base) {
		return base
	}
	for n := 2; n < 1000; n++ {
		cand := fmt.Sprintf("%s-%d", base, n)
		if !exists(cand) {
			return cand
		}
	}
	return fmt.Sprintf("%s-%d", base, len(existing)+1)
}

// SetGroupTarget changes a domain group's target pool or DIRECT.
func (c *DomainRoutingConfig) SetGroupTarget(id, target string, validPools []string) error {
	if c == nil {
		return errors.New("nil domain routing config")
	}
	nt, err := normalizeRuleTarget(target, validPools)
	if err != nil {
		return err
	}
	for i := range c.Groups {
		if strings.EqualFold(c.Groups[i].ID, strings.TrimSpace(id)) {
			c.Groups[i].Target = nt
			c.NormalizeDefaults()
			return nil
		}
	}
	return fmt.Errorf("группа %q не найдена", id)
}

// SetGroupEnabled toggles whether a domain group participates in routing.
func (c *DomainRoutingConfig) SetGroupEnabled(id string, enabled bool) error {
	if c == nil {
		return errors.New("nil domain routing config")
	}
	for i := range c.Groups {
		if strings.EqualFold(c.Groups[i].ID, strings.TrimSpace(id)) {
			c.Groups[i].Enabled = enabled
			return nil
		}
	}
	return fmt.Errorf("группа %q не найдена", id)
}

// DeleteGroup removes a user-defined group (refusing deletion of built-in groups).
func (c *DomainRoutingConfig) DeleteGroup(id string) error {
	if c == nil {
		return errors.New("nil domain routing config")
	}
	want := strings.ToLower(strings.TrimSpace(id))
	out := make([]DomainGroup, 0, len(c.Groups))
	found := false
	for _, g := range c.Groups {
		if strings.EqualFold(g.ID, want) {
			if g.BuiltIn {
				return errors.New("встроенную группу нельзя удалить — её можно отключить или отредактировать")
			}
			found = true
			continue
		}
		out = append(out, g)
	}
	if !found {
		return fmt.Errorf("группа %q не найдена", id)
	}
	c.Groups = out
	return nil
}

// ResetBuiltInGroup restores a built-in group's default domains and target.
func (c *DomainRoutingConfig) ResetBuiltInGroup(id string) error {
	if c == nil {
		return errors.New("nil domain routing config")
	}
	key := strings.ToLower(strings.TrimSpace(id))
	var def DomainGroup
	switch key {
	case BuiltInWhitelistGroupID:
		def = DefaultRussianWhitelistGroup()
	case BuiltInDPIYouTubeGroupID:
		def = DefaultDPIYouTubeGroup()
	case BuiltInDPIDiscordGroupID:
		def = DefaultDPIDiscordGroup()
	default:
		return fmt.Errorf("неизвестная встроенная группа %q", id)
	}
	for i := range c.Groups {
		if strings.EqualFold(c.Groups[i].ID, key) {
			c.Groups[i] = def
			return nil
		}
	}
	if key == BuiltInWhitelistGroupID {
		c.Groups = append([]DomainGroup{def}, c.Groups...)
	} else {
		c.Groups = append(c.Groups, def)
	}
	return nil
}

// CollectSplitDNSDomains returns domains routed via local Russian DIRECT DNS (77.88.8.8)
// and higher-priority domains overridden back into VPN pools (1.1.1.1 over VPN).
func (c *DomainRoutingConfig) CollectSplitDNSDomains() (directDomains []string, nonDirectOverrides []string) {
	if c == nil || !c.Enabled {
		return nil, nil
	}
	cCopy := *c
	cCopy.NormalizeDefaults()
	dirSeen := make(map[string]bool)
	nonDirSeen := make(map[string]bool)

	addUnique := func(m map[string]bool, s string) {
		t := strings.ToLower(strings.TrimSpace(s))
		if t != "" {
			m[t] = true
		}
	}
	for _, r := range cCopy.SiteRules {
		if r.Target == "direct" {
			addUnique(dirSeen, r.Pattern)
		} else {
			addUnique(nonDirSeen, r.Pattern)
		}
	}
	for _, g := range cCopy.Groups {
		if !g.Enabled {
			continue
		}
		for _, d := range g.Domains {
			if g.Target == "direct" {
				addUnique(dirSeen, d)
			} else {
				addUnique(nonDirSeen, d)
			}
		}
	}
	for _, r := range cCopy.ZoneRules {
		if r.Target == "direct" {
			addUnique(dirSeen, r.Pattern)
		} else {
			addUnique(nonDirSeen, r.Pattern)
		}
	}
	toSorted := func(m map[string]bool) []string {
		out := make([]string, 0, len(m))
		for k := range m {
			out = append(out, k)
		}
		sort.Slice(out, func(i, j int) bool {
			if len(out[i]) != len(out[j]) {
				return len(out[i]) > len(out[j])
			}
			return out[i] < out[j]
		})
		return out
	}
	return toSorted(dirSeen), toSorted(nonDirSeen)
}

// Validate checks rule uniqueness and ensures every target is "direct" or an existing VPN pool ID.
func (c *DomainRoutingConfig) Validate(validPools []string) error {
	if c == nil {
		return nil
	}
	if _, err := normalizeRuleTarget(c.DefaultTarget, validPools); err != nil {
		return fmt.Errorf("domain_routing default_target: %w", err)
	}
	seenZones := make(map[string]string)
	for _, r := range c.ZoneRules {
		p := strings.ToLower(strings.TrimSpace(r.Pattern))
		if p == "" {
			return errors.New("domain_routing zone rule has empty pattern")
		}
		t, err := normalizeRuleTarget(r.Target, validPools)
		if err != nil {
			return fmt.Errorf("domain_routing zone %q: %w", r.Pattern, err)
		}
		if prev, dup := seenZones[p]; dup {
			return fmt.Errorf("duplicate zone rule %q (%s and %s)", r.Pattern, prev, t)
		}
		seenZones[p] = t
	}
	seenSites := make(map[string]string)
	for _, r := range c.SiteRules {
		p := strings.ToLower(strings.TrimSpace(r.Pattern))
		if p == "" {
			return errors.New("domain_routing site rule has empty pattern")
		}
		t, err := normalizeRuleTarget(r.Target, validPools)
		if err != nil {
			return fmt.Errorf("domain_routing site %q: %w", r.Pattern, err)
		}
		if prev, dup := seenSites[p]; dup {
			return fmt.Errorf("duplicate site rule %q (%s and %s)", r.Pattern, prev, t)
		}
		seenSites[p] = t
	}
	seenGroups := make(map[string]bool)
	for _, g := range c.Groups {
		gid := strings.ToLower(strings.TrimSpace(g.ID))
		if gid == "" {
			return errors.New("domain_routing group has empty id")
		}
		if seenGroups[gid] {
			return fmt.Errorf("duplicate domain_routing group id %q", g.ID)
		}
		seenGroups[gid] = true
		if g.Enabled {
			if _, err := normalizeRuleTarget(g.Target, validPools); err != nil {
				return fmt.Errorf("domain_routing group %q: %w", g.ID, err)
			}
		}
	}
	return nil
}

// NormalizeZoneInput normalizes a TLD/zone input (e.g. ".ru", "РФ", "xn--p1ai", ".co.uk", "localhost").
func NormalizeZoneInput(raw string) (pattern string, display string, err error) {
	asciiHost, dispHost, err := normalizeHostTokens(raw, false)
	if err != nil {
		return "", "", fmt.Errorf("некорректная доменная зона %q: %w", raw, err)
	}
	if asciiHost == "localhost" {
		return "localhost", "localhost", nil
	}
	if asciiHost == "xn--p1ai" {
		return "xn--p1ai", ".рф", nil
	}
	return asciiHost, "." + dispHost, nil
}

// NormalizeSiteInput normalizes an exact site/domain exception (e.g. "https://youtube.com/watch?v=1", "сайт.рф").
func NormalizeSiteInput(raw string) (pattern string, display string, err error) {
	asciiHost, dispHost, err := normalizeHostTokens(raw, true)
	if err != nil {
		return "", "", fmt.Errorf("некорректный домен сайта %q: %w", raw, err)
	}
	if asciiHost != "localhost" && !strings.Contains(asciiHost, ".") {
		return "", "", fmt.Errorf("укажите полный домен сайта (например example.com), а не одиночную зону %q", raw)
	}
	if net.ParseIP(asciiHost) != nil {
		return "", "", errors.New("укажите доменное имя сайта, а не IP-адрес")
	}
	return asciiHost, dispHost, nil
}

func normalizeRuleTarget(target string, validPools []string) (string, error) {
	t := strings.ToLower(strings.TrimSpace(target))
	if t == "direct" || t == TargetDPIDirect {
		return t, nil
	}
	for _, vp := range validPools {
		if strings.ToLower(strings.TrimSpace(vp)) == t {
			return t, nil
		}
	}
	return "", fmt.Errorf("неизвестная цель маршрута %q", target)
}

func dedupeAndSortRules(in []DomainRule) []DomainRule {
	if len(in) == 0 {
		return []DomainRule{}
	}
	byPat := make(map[string]DomainRule, len(in))
	order := make([]string, 0, len(in))
	for _, r := range in {
		pat := strings.ToLower(strings.TrimSpace(r.Pattern))
		if pat == "" {
			continue
		}
		tgt := strings.ToLower(strings.TrimSpace(r.Target))
		if tgt == "" {
			continue
		}
		disp := strings.TrimSpace(r.Display)
		if disp == "" {
			disp = pat
		}
		if _, exists := byPat[pat]; !exists {
			order = append(order, pat)
		}
		byPat[pat] = DomainRule{Pattern: pat, Display: disp, Target: tgt}
	}
	out := make([]DomainRule, 0, len(byPat))
	for _, pat := range order {
		out = append(out, byPat[pat])
	}
	sort.Slice(out, func(i, j int) bool {
		if len(out[i].Pattern) != len(out[j].Pattern) {
			return len(out[i].Pattern) > len(out[j].Pattern)
		}
		return out[i].Pattern < out[j].Pattern
	})
	return out
}

func domainMatchesSuffix(host, suffix string) bool {
	return host == suffix || strings.HasSuffix(host, "."+suffix)
}

func normalizeHostTokens(raw string, allowURLPath bool) (asciiHost string, displayHost string, err error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", "", errors.New("пустое значение")
	}
	if strings.Contains(s, "://") {
		if u, uErr := url.Parse(s); uErr == nil && u.Host != "" {
			s = u.Host
		}
	} else if allowURLPath {
		if idx := strings.IndexAny(s, "/?#"); idx >= 0 {
			s = s[:idx]
		}
	}
	if strings.Contains(s, ":") {
		if h, _, splitErr := net.SplitHostPort(s); splitErr == nil {
			s = h
		} else {
			s = strings.SplitN(s, ":", 2)[0]
		}
	}
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.TrimPrefix(s, "*.")
	s = strings.Trim(s, ".")
	if s == "" {
		return "", "", errors.New("пустое доменное имя")
	}
	if strings.ContainsAny(s, " \t\r\n/\\") {
		return "", "", errors.New("содержит пробелы или недопустимые символы")
	}

	labels := strings.Split(s, ".")
	asciiLabels := make([]string, len(labels))
	dispLabels := make([]string, len(labels))
	for i, lbl := range labels {
		if lbl == "" || strings.HasPrefix(lbl, "-") || strings.HasSuffix(lbl, "-") {
			return "", "", fmt.Errorf("пустая или некорректная метка %q", lbl)
		}
		enc, pErr := idnaLabelToASCII(lbl)
		if pErr != nil {
			return "", "", pErr
		}
		asciiLabels[i] = enc
		if lbl == "xn--p1ai" {
			dispLabels[i] = "рф"
		} else {
			dispLabels[i] = lbl
		}
	}
	return strings.Join(asciiLabels, "."), strings.Join(dispLabels, "."), nil
}

// Pure-Go RFC 3492 Punycode label encoder for IDN domain zones & sites (e.g. "рф" -> "xn--p1ai").
func idnaLabelToASCII(label string) (string, error) {
	hasNonASCII := false
	for _, r := range label {
		if r > 0x7F {
			hasNonASCII = true
			break
		}
		if !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-') {
			return "", fmt.Errorf("недопустимый символ %q", r)
		}
	}
	if !hasNonASCII {
		return label, nil
	}

	const (
		base        = 36
		tmin        = 1
		tmax        = 26
		skew        = 38
		damp        = 700
		initialBias = 72
		initialN    = 128
	)
	var out strings.Builder
	out.WriteString("xn--")

	var runes []rune
	basicCount := 0
	for _, r := range label {
		if r <= 0x7F {
			if !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-') {
				return "", fmt.Errorf("недопустимый ASCII-символ %q", r)
			}
			out.WriteRune(r)
			basicCount++
		} else if unicode.IsSpace(r) || unicode.IsControl(r) {
			return "", fmt.Errorf("недопустимый символ %q", r)
		}
		runes = append(runes, r)
	}
	if basicCount > 0 {
		out.WriteByte('-')
	}

	adapt := func(delta, numPoints int, firstTime bool) int {
		if firstTime {
			delta /= damp
		} else {
			delta /= 2
		}
		delta += delta / numPoints
		k := 0
		for delta > ((base-tmin)*tmax)/2 {
			delta /= base - tmin
			k += base
		}
		return k + (((base - tmin + 1) * delta) / (delta + skew))
	}
	encodeDigit := func(d int) byte {
		if d < 26 {
			return byte('a' + d)
		}
		return byte('0' + (d - 26))
	}

	n := initialN
	delta := 0
	bias := initialBias
	h := basicCount
	total := len(runes)

	for h < total {
		m := int(^uint(0) >> 1)
		for _, r := range runes {
			if int(r) >= n && int(r) < m {
				m = int(r)
			}
		}
		delta += (m - n) * (h + 1)
		n = m
		for _, r := range runes {
			if int(r) < n {
				delta++
			}
			if int(r) == n {
				q := delta
				for k := base; ; k += base {
					t := k - bias
					if t < tmin {
						t = tmin
					} else if t > tmax {
						t = tmax
					}
					if q < t {
						break
					}
					out.WriteByte(encodeDigit(t + ((q - t) % (base - t))))
					q = (q - t) / (base - t)
				}
				out.WriteByte(encodeDigit(q))
				bias = adapt(delta, h+1, h == basicCount)
				delta = 0
				h++
			}
		}
		delta++
		n++
	}
	return out.String(), nil
}
