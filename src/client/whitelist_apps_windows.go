//go:build windows

package main

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// WhitelistAppPresetDef describes one built-in Russian desktop application covered by
// the unified "Приложения Белого списка РФ" preset.
type WhitelistAppPresetDef struct {
	ID             string   `json:"id"`
	Name           string   `json:"name"`
	Category       string   `json:"category"` // messenger | ecosystem | work | game | media
	ExeNames       []string `json:"exe_names"`
	HelperExeNames []string `json:"helper_exe_names,omitempty"`
	PathContains   []string `json:"path_contains,omitempty"`
	KnownPaths     []string `json:"known_paths,omitempty"`
}

// WhitelistAppView is exposed to the React UI so the user sees the entire unified preset,
// which apps are installed on this PC, and can toggle/override any single app.
type WhitelistAppView struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	Category      string `json:"category"`
	ExePath       string `json:"exe_path,omitempty"`
	Installed     bool   `json:"installed"`
	Excluded      bool   `json:"excluded"`
	Custom        bool   `json:"custom,omitempty"`
	EffectivePool string `json:"effective_pool"` // direct | pool1..pool4 | auto | not_installed
}

// BuiltInWhitelistAppDefs returns the curated Russian desktop applications preset:
// messengers, ecosystems, government/EDS/accounting tools, and Russian game launchers.
func BuiltInWhitelistAppDefs() []WhitelistAppPresetDef {
	localApp := os.Getenv("LOCALAPPDATA")
	roamingApp := os.Getenv("APPDATA")
	progFiles := os.Getenv("ProgramFiles")
	if progFiles == "" {
		progFiles = `C:\Program Files`
	}
	progFiles86 := os.Getenv("ProgramFiles(x86)")
	if progFiles86 == "" {
		progFiles86 = `C:\Program Files (x86)`
	}
	progData := os.Getenv("ProgramData")
	if progData == "" {
		progData = `C:\ProgramData`
	}

	joinIf := func(base, rel string) string {
		if strings.TrimSpace(base) == "" {
			return ""
		}
		return filepath.Join(base, rel)
	}

	return []WhitelistAppPresetDef{
		{
			ID:             "ru-app-max",
			Name:           "MAX (Мессенджер)",
			Category:       "messenger",
			ExeNames:       []string{"max.exe", "maxdesktop.exe"},
			HelperExeNames: []string{"max-service.exe", "max_service.exe"},
			KnownPaths: []string{
				joinIf(localApp, `Programs\MAX\MAX.exe`),
				joinIf(localApp, `MAX\MAX.exe`),
				joinIf(localApp, `Programs\max-desktop\MAX.exe`),
				joinIf(progFiles, `MAX\MAX.exe`),
			},
		},
		{
			ID:       "ru-app-vk-messenger",
			Name:     "VK Мессенджер / VK Звонки",
			Category: "messenger",
			ExeNames: []string{"vkmessenger.exe", "vk messenger.exe", "vkcalls.exe", "vk calls.exe"},
			KnownPaths: []string{
				joinIf(localApp, `Programs\VK Messenger\VK Messenger.exe`),
				joinIf(localApp, `VK Messenger\VK Messenger.exe`),
				joinIf(localApp, `Programs\VK Calls\VK Calls.exe`),
			},
		},
		{
			ID:       "ru-app-yandex-telemost",
			Name:     "Яндекс Телемост / Мессенджер",
			Category: "messenger",
			ExeNames: []string{"telemost.exe", "yandextelemost.exe", "yandexmessenger.exe"},
			KnownPaths: []string{
				joinIf(localApp, `Programs\YandexTelemost\YandexTelemost.exe`),
				joinIf(localApp, `Yandex\YandexTelemost\YandexTelemost.exe`),
				joinIf(localApp, `Yandex\YandexMessenger\YandexMessenger.exe`),
			},
		},
		{
			ID:       "ru-app-mts-link",
			Name:     "МТС Линк (Webinar)",
			Category: "messenger",
			ExeNames: []string{"mtslink.exe", "mts-link.exe", "webinar.exe"},
			KnownPaths: []string{
				joinIf(localApp, `Programs\MTS Link\MTS Link.exe`),
				joinIf(localApp, `Programs\mts-link\mtslink.exe`),
			},
		},
		{
			ID:       "ru-app-kontur-talk",
			Name:     "Контур.Толк",
			Category: "messenger",
			ExeNames: []string{"konturtalk.exe", "kontur.talk.exe", "ktalk.exe"},
			KnownPaths: []string{
				joinIf(localApp, `Programs\Kontur.Talk\Kontur.Talk.exe`),
				joinIf(localApp, `Programs\ktalk\ktalk.exe`),
			},
		},
		{
			ID:             "ru-app-yandex-browser",
			Name:           "Яндекс Браузер",
			Category:       "ecosystem",
			ExeNames:       []string{"browser.exe"},
			HelperExeNames: []string{"service_update.exe", "yandex.exe"},
			PathContains:   []string{"yandex"},
			KnownPaths: []string{
				joinIf(localApp, `Yandex\YandexBrowser\Application\browser.exe`),
				joinIf(progFiles86, `Yandex\YandexBrowser\Application\browser.exe`),
				joinIf(progFiles, `Yandex\YandexBrowser\Application\browser.exe`),
			},
		},
		{
			ID:       "ru-app-yandex-music",
			Name:     "Яндекс Музыка",
			Category: "media",
			ExeNames: []string{"yandexmusic.exe", "яндекс музыка.exe"},
			KnownPaths: []string{
				joinIf(localApp, `Programs\YandexMusic\Яндекс Музыка.exe`),
				joinIf(localApp, `Programs\YandexMusic\YandexMusic.exe`),
			},
		},
		{
			ID:       "ru-app-yandex-disk",
			Name:     "Яндекс Диск",
			Category: "ecosystem",
			ExeNames: []string{"yandexdisk2.exe", "yandexdisk.exe"},
			KnownPaths: []string{
				joinIf(roamingApp, `Yandex\YandexDisk2\YandexDisk2.exe`),
				joinIf(roamingApp, `Yandex\YandexDisk\YandexDisk.exe`),
			},
		},
		{
			ID:       "ru-app-mail-cloud",
			Name:     "Облако Mail.ru (Диск-О)",
			Category: "ecosystem",
			ExeNames: []string{"disk-o.exe", "cloudmailru.exe"},
			KnownPaths: []string{
				joinIf(localApp, `Programs\Disk-O\Disk-O.exe`),
				joinIf(localApp, `Mail.Ru\Cloud\CloudMailRu.exe`),
			},
		},
		{
			ID:       "ru-app-2gis",
			Name:     "2ГИС (Десктоп)",
			Category: "ecosystem",
			ExeNames: []string{"2gis.exe", "grym.exe"},
			KnownPaths: []string{
				joinIf(progFiles86, `2gis\3.0\grym.exe`),
				joinIf(progFiles, `2gis\3.0\grym.exe`),
			},
		},
		{
			ID:       "ru-app-cryptopro",
			Name:     "КриптоПро CSP / Инструменты ЭЦП",
			Category: "work",
			ExeNames: []string{"cptools.exe", "cpconfig.exe", "cadescom.exe"},
			KnownPaths: []string{
				joinIf(progFiles, `Crypto Pro\CSP\cptools.exe`),
				joinIf(progFiles86, `Crypto Pro\CSP\cptools.exe`),
			},
		},
		{
			ID:       "ru-app-kontur-plugin",
			Name:     "Контур.Плагин / Диадок",
			Category: "work",
			ExeNames: []string{"kontur.plugin.exe", "konturplugin.exe", "diadoc.exe"},
			KnownPaths: []string{
				joinIf(localApp, `Kontur\Plugin\Kontur.Plugin.exe`),
				joinIf(progFiles86, `SKB Kontur\Kontur.Plugin\Kontur.Plugin.exe`),
			},
		},
		{
			ID:       "ru-app-sbis",
			Name:     "СБИС (Тензор) Плагин / Клиент",
			Category: "work",
			ExeNames: []string{"sbis3plugin.exe", "sbis.exe"},
			KnownPaths: []string{
				joinIf(progFiles86, `Tensor\SBIS3Plugin\sbis3plugin.exe`),
				joinIf(progFiles, `Tensor\SBIS3Plugin\sbis3plugin.exe`),
				joinIf(localApp, `Tensor\SBIS3Plugin\sbis3plugin.exe`),
			},
		},
		{
			ID:       "ru-app-1c",
			Name:     "1С:Предприятие",
			Category: "work",
			ExeNames: []string{"1cv8.exe", "1cv8c.exe", "1cestart.exe"},
			KnownPaths: []string{
				joinIf(progFiles, `1cv8\common\1cestart.exe`),
				joinIf(progFiles86, `1cv8\common\1cestart.exe`),
			},
		},
		{
			ID:           "ru-app-r7-myoffice",
			Name:         "Р7-Офис / МойОфис",
			Category:     "work",
			ExeNames:     []string{"r7-office.exe", "editors.exe", "myoffice.exe", "myoffice-text.exe"},
			PathContains: []string{"r7-office", "r7", "myoffice"},
			KnownPaths: []string{
				joinIf(progFiles, `R7-Office\DesktopEditors\DesktopEditors.exe`),
				joinIf(progFiles, `MyOffice\MyOffice.exe`),
			},
		},
		{
			ID:       "ru-app-sber",
			Name:     "СберБизнес / СберКлиент",
			Category: "work",
			ExeNames: []string{"sberbusiness.exe", "sberclient.exe"},
		},
		{
			ID:           "ru-app-vk-play",
			Name:         "VK Play Игровой центр",
			Category:     "game",
			ExeNames:     []string{"vkplay.exe", "gamecenter.exe"},
			PathContains: []string{"vkplay", "mygames", "mail.ru", "gamecenter"},
			KnownPaths: []string{
				joinIf(localApp, `GameCenter\GameCenter.exe`),
				joinIf(localApp, `VKPlay\GameCenter\GameCenter.exe`),
			},
		},
		{
			ID:           "ru-app-lesta",
			Name:         "Lesta Game Center (Мир Танков)",
			Category:     "game",
			ExeNames:     []string{"lgc.exe", "wgc.exe"},
			PathContains: []string{"lesta"},
			KnownPaths: []string{
				joinIf(progData, `Lesta\GameCenter\lgc.exe`),
				joinIf(progFiles86, `Lesta\GameCenter\lgc.exe`),
			},
		},
	}
}

func matchesWhitelistAppNameList(names []string, pathContains []string, exePath string) bool {
	clean := filepath.Clean(strings.TrimSpace(exePath))
	if clean == "" {
		return false
	}
	lowPath := strings.ToLower(clean)
	lowBase := strings.ToLower(filepath.Base(clean))
	nameMatch := false
	for _, n := range names {
		if lowBase == strings.ToLower(strings.TrimSpace(n)) {
			nameMatch = true
			break
		}
	}
	if !nameMatch {
		return false
	}
	if len(pathContains) == 0 {
		return true
	}
	for _, sub := range pathContains {
		if strings.Contains(lowPath, strings.ToLower(sub)) {
			return true
		}
	}
	return false
}

func matchesWhitelistAppDef(def WhitelistAppPresetDef, exePath string) bool {
	return matchesWhitelistAppNameList(def.ExeNames, def.PathContains, exePath)
}

func matchesWhitelistAppDefOrHelper(def WhitelistAppPresetDef, exePath string) bool {
	if matchesWhitelistAppNameList(def.ExeNames, def.PathContains, exePath) {
		return true
	}
	if len(def.HelperExeNames) > 0 && matchesWhitelistAppNameList(def.HelperExeNames, def.PathContains, exePath) {
		return true
	}
	return false
}

// detectWhitelistAppsFromCandidates resolves installed paths for each built-in Russian app preset
// using discovered installed/running apps plus well-known Windows install paths.
func detectWhitelistAppsFromCandidates(defs []WhitelistAppPresetDef, candidates []DiscoveredApp, checkDisk bool) map[string]string {
	found := make(map[string]string)
	for _, def := range defs {
		for _, c := range candidates {
			if matchesWhitelistAppDef(def, c.ExePath) {
				found[def.ID] = filepath.Clean(c.ExePath)
				break
			}
		}
		if _, ok := found[def.ID]; !ok && checkDisk {
			for _, kp := range def.KnownPaths {
				if strings.TrimSpace(kp) == "" {
					continue
				}
				if st, err := os.Stat(kp); err == nil && !st.IsDir() {
					found[def.ID] = filepath.Clean(kp)
					break
				}
			}
		}
	}
	return found
}

func discoverHelperPathsForApp(def WhitelistAppPresetDef, mainExe string) []string {
	if strings.TrimSpace(mainExe) == "" || len(def.HelperExeNames) == 0 {
		return nil
	}
	appDir := filepath.Dir(filepath.Clean(mainExe))
	var found []string
	seen := make(map[string]bool)
	tryAdd := func(candidate string) {
		clean := filepath.Clean(candidate)
		if st, err := os.Stat(clean); err == nil && !st.IsDir() {
			low := strings.ToLower(clean)
			if !seen[low] {
				seen[low] = true
				found = append(found, clean)
			}
		}
	}
	entries, _ := os.ReadDir(appDir)
	for _, helper := range def.HelperExeNames {
		h := strings.TrimSpace(helper)
		if h == "" {
			continue
		}
		tryAdd(filepath.Join(appDir, h))
		for _, ent := range entries {
			if ent.IsDir() {
				tryAdd(filepath.Join(appDir, ent.Name(), h))
			}
		}
	}
	return found
}

// buildWhitelistAppViews merges detected built-in preset apps, user custom preset apps,
// point exclusions, explicit pool/direct overrides, and the current WhitelistTarget.
func buildWhitelistAppViews(snap VaultData, detected map[string]string, wlTarget string) ([]WhitelistAppView, []string) {
	defs := BuiltInWhitelistAppDefs()
	excluded := make(map[string]bool, len(snap.WhitelistAppsExcluded))
	for _, ex := range snap.WhitelistAppsExcluded {
		excluded[strings.ToLower(strings.TrimSpace(ex))] = true
	}

	explicitPool := make(map[string]string)
	for _, p := range snap.Pools {
		for _, a := range p.Apps {
			explicitPool[strings.ToLower(filepath.Clean(a))] = strings.ToLower(p.ID)
		}
	}
	for _, a := range snap.DirectApps {
		explicitPool[strings.ToLower(filepath.Clean(a))] = "direct"
	}

	presetEnabled := snap.IsWhitelistAppsEnabled()
	if wlTarget == "" || wlTarget == "disabled" {
		wlTarget = "direct"
	}

	views := make([]WhitelistAppView, 0, len(defs)+len(snap.WhitelistAppsCustom))
	activePaths := make([]string, 0)
	seenPaths := make(map[string]bool)

	for _, def := range defs {
		exe := detected[def.ID]
		installed := exe != ""
		normExe := ""
		if installed {
			normExe = strings.ToLower(filepath.Clean(exe))
		}
		isExcl := excluded[strings.ToLower(def.ID)] || (normExe != "" && excluded[normExe])

		eff := "not_installed"
		if installed {
			if pin, ok := explicitPool[normExe]; ok {
				eff = pin
			} else if presetEnabled && !isExcl {
				eff = wlTarget
				if !seenPaths[normExe] {
					seenPaths[normExe] = true
					activePaths = append(activePaths, exe)
				}
				for _, helperPath := range discoverHelperPathsForApp(def, exe) {
					normHelper := strings.ToLower(filepath.Clean(helperPath))
					if !seenPaths[normHelper] {
						seenPaths[normHelper] = true
						activePaths = append(activePaths, helperPath)
					}
				}
			} else if snap.IsSystemWide() {
				eff = "auto"
			} else {
				eff = "direct"
			}
		}

		views = append(views, WhitelistAppView{
			ID:            def.ID,
			Name:          def.Name,
			Category:      def.Category,
			ExePath:       exe,
			Installed:     installed,
			Excluded:      isExcl,
			EffectivePool: eff,
		})
	}

	// Custom user apps added directly to the White List preset.
	for _, raw := range snap.WhitelistAppsCustom {
		clean := filepath.Clean(strings.TrimSpace(raw))
		if clean == "" {
			continue
		}
		normExe := strings.ToLower(clean)
		isExcl := excluded[normExe]
		eff := "auto"
		if pin, ok := explicitPool[normExe]; ok {
			eff = pin
		} else if presetEnabled && !isExcl {
			eff = wlTarget
			if !seenPaths[normExe] {
				seenPaths[normExe] = true
				activePaths = append(activePaths, clean)
			}
		} else if !snap.IsSystemWide() {
			eff = "direct"
		}
		views = append(views, WhitelistAppView{
			ID:            "custom:" + normExe,
			Name:          friendlyAppName(filepath.Base(clean)),
			Category:      "custom",
			ExePath:       clean,
			Installed:     true,
			Excluded:      isExcl,
			Custom:        true,
			EffectivePool: eff,
		})
	}

	sort.SliceStable(views, func(i, j int) bool {
		if views[i].Installed != views[j].Installed {
			return views[i].Installed
		}
		if views[i].Custom != views[j].Custom {
			return views[i].Custom
		}
		return i < j
	})
	sort.Strings(activePaths)
	return views, activePaths
}
