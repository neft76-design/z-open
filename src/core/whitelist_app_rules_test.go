package core

import "testing"

func TestDynamicAppPresetMatchingPortableInstallersAndExclusions(t *testing.T) {
	cfg := &DynamicAppPresetConfig{
		Enabled: true,
		Target:  "direct",
		Rules:   DefaultRussianAppRules(),
	}

	// 1. Portable MAX on USB drive (arbitrary path) matches by exe name.
	m := cfg.Match(`E:\Flash\PortableApps\MAX.exe`, "", "", "")
	if !m.Matched || m.RuleID != "ru-app-max" || m.Target != "direct" {
		t.Fatalf("expected portable MAX match, got %+v", m)
	}

	// 2. MAX installer with arbitrary filename matches via offline Authenticode publisher!
	m = cfg.Match(`C:\Users\user\Downloads\setup_12345.exe`, "Communication Platform LLC", "MAX Setup", "OOO Communication Platform")
	if !m.Matched || m.RuleID != "ru-app-max" || m.MatchedBy != "publisher" {
		t.Fatalf("expected MAX installer match via publisher, got %+v", m)
	}

	// 3. Portable Yandex Browser on D:\MyBrowser\browser.exe matches via publisher even without "yandex" in path.
	m = cfg.Match(`D:\MyBrowser\browser.exe`, "YANDEX LLC", "Yandex Browser", "YANDEX LLC")
	if !m.Matched || m.RuleID != "ru-app-yandex-browser" {
		t.Fatalf("expected portable Yandex Browser match via publisher, got %+v", m)
	}

	// 4. Unrelated browser.exe without Yandex path or publisher MUST NOT match.
	m = cfg.Match(`C:\Apps\SomeBrowser\browser.exe`, "Other Corp", "Other Browser", "Other Corp")
	if m.Matched {
		t.Fatalf("unrelated browser.exe must NOT match, got %+v", m)
	}

	// 5. Point exclusion of Yandex Browser MUST block browser.exe, service_update.exe, and Yandex.exe
	// even though they are signed by YANDEX LLC (must not be hijacked by ru-app-yandex-music)!
	m = cfg.Match(`C:\Program Files (x86)\Yandex\YandexBrowser\26.11.1.1152\service_update.exe`, "YANDEX LLC", "Yandex Browser", "YANDEX LLC")
	if !m.Matched || m.RuleID != "ru-app-yandex-browser" {
		t.Fatalf("expected service_update.exe to match ru-app-yandex-browser before exclusion, got %+v", m)
	}
	m = cfg.Match(`C:\Users\user\AppData\Local\Yandex\YaPin\Yandex.exe`, "YANDEX LLC", "Yandex Browser", "YANDEX LLC")
	if !m.Matched || m.RuleID != "ru-app-yandex-browser" {
		t.Fatalf("expected YaPin Yandex.exe to match ru-app-yandex-browser before exclusion, got %+v", m)
	}

	cfg.ExcludedIDs = []string{"ru-app-yandex-browser"}
	m = cfg.Match(`D:\MyBrowser\browser.exe`, "YANDEX LLC", "Yandex Browser", "YANDEX LLC")
	if m.Matched {
		t.Fatalf("excluded Yandex Browser must NOT fall through to generic Yandex publisher rule, got %+v", m)
	}
	m = cfg.Match(`C:\Program Files (x86)\Yandex\YandexBrowser\26.11.1.1152\service_update.exe`, "YANDEX LLC", "Yandex Browser", "YANDEX LLC")
	if m.Matched {
		t.Fatalf("excluded Yandex Browser service_update.exe must NOT match ru-app-yandex-music, got %+v", m)
	}
	m = cfg.Match(`C:\Users\user\AppData\Local\Yandex\YaPin\Yandex.exe`, "YANDEX LLC", "Yandex Browser", "YANDEX LLC")
	if m.Matched {
		t.Fatalf("excluded YaPin Yandex.exe must NOT match ru-app-yandex-music, got %+v", m)
	}
	// While Yandex Music installer still matches!
	m = cfg.Match(`C:\Users\user\Downloads\YandexMusicSetup.exe`, "YANDEX LLC", "Yandex Music", "YANDEX LLC")
	if !m.Matched || m.RuleID != "ru-app-yandex-music" {
		t.Fatalf("expected Yandex Music installer to still match, got %+v", m)
	}

	// 6. Custom .exe in preset works from any path or exact path, and follows Target="pool1".
	cfg.Target = "pool1"
	cfg.CustomExes = []string{`D:\CustomBank\client.exe`}
	m = cfg.Match(`D:\CustomBank\client.exe`, "", "", "")
	if !m.Matched || m.Target != "pool1" || m.MatchedBy != "custom" {
		t.Fatalf("expected custom exe match -> pool1, got %+v", m)
	}
}
