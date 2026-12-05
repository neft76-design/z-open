package core

import (
	"path/filepath"
	"strings"
)

// DynamicAppRule defines a portable, path-independent matching rule for a Russian White List
// desktop application, its installers, updaters, and background helper services.
type DynamicAppRule struct {
	ID                string   `json:"id"`
	Name              string   `json:"name"`
	Category          string   `json:"category"` // messenger | ecosystem | work | game | media
	ExeNames          []string `json:"exe_names"`
	PathContains      []string `json:"path_contains,omitempty"`
	PublisherContains []string `json:"publisher_contains,omitempty"`
	MatchAnyExeByPub  bool     `json:"match_any_exe_by_pub,omitempty"`
}

// DynamicAppPresetConfig is serialized into PoolPolicy so snc-service automatically catches
// newly installed, portable, or background-launched Russian apps on the fly without rescanning.
type DynamicAppPresetConfig struct {
	Enabled     bool             `json:"enabled"`
	Target      string           `json:"target"` // "direct" (default) | "pool1".."pool4"
	ExcludedIDs []string         `json:"excluded_ids,omitempty"`
	CustomExes  []string         `json:"custom_exes,omitempty"`
	Rules       []DynamicAppRule `json:"rules,omitempty"`
}

// DynamicAppMatchResult explains why a running executable matched the dynamic White List preset.
type DynamicAppMatchResult struct {
	Matched   bool
	RuleID    string
	RuleName  string
	MatchedBy string // custom | exe_name | exe_and_publisher | publisher
	Target    string
}

// DefaultRussianAppRules returns the built-in curated catalog of Russian desktop applications,
// supporting arbitrary install directories, portable builds, installers, and helper services.
func DefaultRussianAppRules() []DynamicAppRule {
	return []DynamicAppRule{
		{
			ID:                "ru-app-max",
			Name:              "MAX (Мессенджер)",
			Category:          "messenger",
			ExeNames:          []string{"max.exe", "maxdesktop.exe", "max-service.exe", "max_service.exe"},
			PublisherContains: []string{"communication platform", "коммуникационная платформа", "oneme"},
			MatchAnyExeByPub:  true,
		},
		{
			ID:                "ru-app-vk-messenger",
			Name:              "VK Мессенджер / VK Звонки",
			Category:          "messenger",
			ExeNames:          []string{"vkmessenger.exe", "vk messenger.exe", "vkcalls.exe", "vk calls.exe"},
			PublisherContains: []string{"vk llc", "ооо «вк»", "вконтакте", "vkontakte", "odnoklassniki"},
			MatchAnyExeByPub:  true,
		},
		{
			ID:                "ru-app-yandex-telemost",
			Name:              "Яндекс Телемост / Мессенджер",
			Category:          "messenger",
			ExeNames:          []string{"telemost.exe", "yandextelemost.exe", "yandexmessenger.exe"},
			PublisherContains: []string{"yandex llc", "ооо «яндекс»", "yandex"},
		},
		{
			ID:                "ru-app-mts-link",
			Name:              "МТС Линк (Webinar)",
			Category:          "messenger",
			ExeNames:          []string{"mtslink.exe", "mts-link.exe", "webinar.exe"},
			PublisherContains: []string{"mts link", "мтс линк", "webinar technologies"},
			MatchAnyExeByPub:  true,
		},
		{
			ID:                "ru-app-kontur-talk",
			Name:              "Контур.Толк",
			Category:          "messenger",
			ExeNames:          []string{"konturtalk.exe", "kontur.talk.exe", "ktalk.exe"},
			PublisherContains: []string{"skb kontur", "скб контур"},
		},
		{
			ID:                "ru-app-yandex-browser",
			Name:              "Яндекс Браузер",
			Category:          "ecosystem",
			ExeNames:          []string{"browser.exe", "service_update.exe", "yandex.exe"},
			PathContains:      []string{"yandex"},
			PublisherContains: []string{"yandex llc", "ооо «яндекс»", "yandex"},
		},
		{
			ID:                "ru-app-yandex-music",
			Name:              "Яндекс Музыка",
			Category:          "media",
			ExeNames:          []string{"yandexmusic.exe", "яндекс музыка.exe"},
			PublisherContains: []string{"yandex music", "яндекс музыка"},
			MatchAnyExeByPub:  true,
		},
		{
			ID:                "ru-app-yandex-disk",
			Name:              "Яндекс Диск",
			Category:          "ecosystem",
			ExeNames:          []string{"yandexdisk2.exe", "yandexdisk.exe"},
			PublisherContains: []string{"yandex llc", "ооо «яндекс»", "yandex"},
		},
		{
			ID:                "ru-app-mail-cloud",
			Name:              "Облако Mail.ru (Диск-О)",
			Category:          "ecosystem",
			ExeNames:          []string{"disk-o.exe", "cloudmailru.exe"},
			PublisherContains: []string{"mail.ru", "vk llc"},
		},
		{
			ID:                "ru-app-2gis",
			Name:              "2ГИС (Десктоп)",
			Category:          "ecosystem",
			ExeNames:          []string{"2gis.exe", "grym.exe"},
			PublisherContains: []string{"2gis", "дубльгис", "doublegis"},
			MatchAnyExeByPub:  true,
		},
		{
			ID:                "ru-app-cryptopro",
			Name:              "КриптоПро CSP / Инструменты ЭЦП",
			Category:          "work",
			ExeNames:          []string{"cptools.exe", "cpconfig.exe", "cadescom.exe"},
			PublisherContains: []string{"crypto-pro", "крипто-про", "cryptopro"},
			MatchAnyExeByPub:  true,
		},
		{
			ID:                "ru-app-kontur-plugin",
			Name:              "Контур.Плагин / Диадок",
			Category:          "work",
			ExeNames:          []string{"kontur.plugin.exe", "konturplugin.exe", "diadoc.exe"},
			PublisherContains: []string{"skb kontur", "скб контур"},
			MatchAnyExeByPub:  true,
		},
		{
			ID:                "ru-app-sbis",
			Name:              "СБИС (Тензор) Плагин / Клиент",
			Category:          "work",
			ExeNames:          []string{"sbis3plugin.exe", "sbis.exe"},
			PublisherContains: []string{"tensor company", "компания тензор", "тензор"},
			MatchAnyExeByPub:  true,
		},
		{
			ID:                "ru-app-1c",
			Name:              "1С:Предприятие",
			Category:          "work",
			ExeNames:          []string{"1cv8.exe", "1cv8c.exe", "1cestart.exe"},
			PublisherContains: []string{"1c-soft", "1c company", "ооо «1с»", "фирма 1с", "1c:enterprise"},
			MatchAnyExeByPub:  true,
		},
		{
			ID:                "ru-app-r7-myoffice",
			Name:              "Р7-Офис / МойОфис",
			Category:          "work",
			ExeNames:          []string{"r7-office.exe", "desktopeditors.exe", "editors.exe", "myoffice.exe", "myoffice-text.exe"},
			PathContains:      []string{"r7-office", "r7", "myoffice"},
			PublisherContains: []string{"r7-office", "р7-офис", "новые облачные технологии", "myoffice", "мойофис"},
		},
		{
			ID:                "ru-app-sber",
			Name:              "СберБизнес / СберКлиент",
			Category:          "work",
			ExeNames:          []string{"sberbusiness.exe", "sberclient.exe"},
			PublisherContains: []string{"sberbank", "сбербанк", "пао сбербанк"},
			MatchAnyExeByPub:  true,
		},
		{
			ID:                "ru-app-vk-play",
			Name:              "VK Play Игровой центр",
			Category:          "game",
			ExeNames:          []string{"vkplay.exe", "gamecenter.exe"},
			PathContains:      []string{"vkplay", "mygames", "mail.ru", "gamecenter"},
			PublisherContains: []string{"vk play", "astrum", "my.games", "mail.ru", "vk llc"},
		},
		{
			ID:                "ru-app-lesta",
			Name:              "Lesta Game Center (Мир Танков)",
			Category:          "game",
			ExeNames:          []string{"lgc.exe", "wgc.exe"},
			PathContains:      []string{"lesta"},
			PublisherContains: []string{"lesta games", "леста", "lesta"},
			MatchAnyExeByPub:  true,
		},
	}
}

// EffectiveRules returns cfg.Rules if populated, otherwise DefaultRussianAppRules().
func (cfg *DynamicAppPresetConfig) EffectiveRules() []DynamicAppRule {
	if cfg != nil && len(cfg.Rules) > 0 {
		return cfg.Rules
	}
	return DefaultRussianAppRules()
}

// EffectiveTarget returns normalized target ("direct" by default, or "pool1".."pool4").
func (cfg *DynamicAppPresetConfig) EffectiveTarget() string {
	if cfg == nil {
		return "direct"
	}
	t := strings.ToLower(strings.TrimSpace(cfg.Target))
	if t == "" || t == "disabled" {
		return "direct"
	}
	return t
}

// Match evaluates whether an executable (from any directory or portable drive) belongs to the
// dynamic White List preset, honoring point exclusions first, then custom entries, then specific
// exe-name rules (with optional path/publisher disambiguation), then publisher/signer rules for
// installers, updaters, portable builds, and background helper services.
func (cfg *DynamicAppPresetConfig) Match(exePath, companyName, productName, signerCN string) DynamicAppMatchResult {
	if cfg == nil || !cfg.Enabled {
		return DynamicAppMatchResult{}
	}
	clean := filepath.Clean(strings.TrimSpace(exePath))
	if clean == "" {
		return DynamicAppMatchResult{}
	}
	lowPath := strings.ToLower(clean)
	lowBase := strings.ToLower(filepath.Base(clean))
	target := cfg.EffectiveTarget()

	excluded := make(map[string]bool, len(cfg.ExcludedIDs))
	for _, ex := range cfg.ExcludedIDs {
		t := strings.ToLower(strings.TrimSpace(ex))
		if t != "" {
			excluded[t] = true
		}
	}
	// Explicit path or basename exclusion always wins immediately.
	if excluded[lowPath] || excluded[lowBase] {
		return DynamicAppMatchResult{}
	}

	// 1. Custom user-added .exe entries in the preset (exact path or basename).
	for _, rawCustom := range cfg.CustomExes {
		cc := strings.ToLower(filepath.Clean(strings.TrimSpace(rawCustom)))
		if cc == "" {
			continue
		}
		if cc == lowPath || cc == lowBase {
			return DynamicAppMatchResult{
				Matched:   true,
				RuleID:    "custom:" + cc,
				RuleName:  filepath.Base(clean),
				MatchedBy: "custom",
				Target:    target,
			}
		}
	}

	pubBlob := strings.ToLower(strings.TrimSpace(signerCN + " | " + companyName + " | " + productName))
	hasPub := strings.Trim(pubBlob, " |") != ""

	matchesPub := func(tokens []string) bool {
		if !hasPub || len(tokens) == 0 {
			return false
		}
		for _, tok := range tokens {
			t := strings.ToLower(strings.TrimSpace(tok))
			if t != "" && strings.Contains(pubBlob, t) {
				return true
			}
		}
		return false
	}
	matchesPath := func(tokens []string) bool {
		for _, tok := range tokens {
			t := strings.ToLower(strings.TrimSpace(tok))
			if t != "" && strings.Contains(lowPath, t) {
				return true
			}
		}
		return false
	}

	rules := cfg.EffectiveRules()

	// 2. Specific rules matching by executable filename (with optional path/publisher disambiguation
	// for generic names like browser.exe, editors.exe, gamecenter.exe).
	for _, r := range rules {
		nameHit := false
		for _, n := range r.ExeNames {
			if lowBase == strings.ToLower(strings.TrimSpace(n)) {
				nameHit = true
				break
			}
		}
		if !nameHit {
			continue
		}
		if len(r.PathContains) > 0 {
			pathOk := matchesPath(r.PathContains)
			pubOk := matchesPub(r.PublisherContains)
			if !pathOk && !pubOk {
				continue
			}
			// If this specific rule is excluded by the user (e.g., Yandex Browser excluded),
			// stop here so Pass 3 (generic Yandex publisher) does not override the exclusion!
			if excluded[strings.ToLower(r.ID)] {
				return DynamicAppMatchResult{}
			}
			by := "exe_name"
			if pubOk {
				by = "exe_and_publisher"
			}
			return DynamicAppMatchResult{
				Matched:   true,
				RuleID:    r.ID,
				RuleName:  r.Name,
				MatchedBy: by,
				Target:    target,
			}
		}
		if excluded[strings.ToLower(r.ID)] {
			return DynamicAppMatchResult{}
		}
		return DynamicAppMatchResult{
			Matched:   true,
			RuleID:    r.ID,
			RuleName:  r.Name,
			MatchedBy: "exe_name",
			Target:    target,
		}
	}

	// 3. Catch installers (e.g. MAXSetup.exe), updaters, helper services (MAX-service.exe),
	// and renamed/portable binaries strictly via offline Authenticode signer / PE CompanyName.
	if hasPub {
		for _, r := range rules {
			if !r.MatchAnyExeByPub || excluded[strings.ToLower(r.ID)] {
				continue
			}
			if matchesPub(r.PublisherContains) {
				return DynamicAppMatchResult{
					Matched:   true,
					RuleID:    r.ID,
					RuleName:  r.Name,
					MatchedBy: "publisher",
					Target:    target,
				}
			}
		}
	}

	return DynamicAppMatchResult{}
}
