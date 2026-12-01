//go:build windows

package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAboutInfoAndLiveDPIModuleVersion(t *testing.T) {
	dataDir := t.TempDir()
	app, err := NewNexusApp(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	app.wlDetectedInit = true
	app.wlDetected = map[string]string{}

	// Without Zapret installed yet.
	about1 := app.GetAboutInfo()
	if about1.AppName != "Z Open" || about1.Author != "Vivaldi" || about1.Version != "1.0.0" {
		t.Fatalf("unexpected about metadata: %+v", about1)
	}
	if about1.RepoURL != "https://github.com/neft76-design/z-open" {
		t.Fatalf("unexpected repo URL: %q", about1.RepoURL)
	}
	if len(about1.Modules) != 7 {
		t.Fatalf("expected 7 modules in build, got %d", len(about1.Modules))
	}
	dpiMod := about1.Modules[len(about1.Modules)-1]
	if dpiMod.Status != "not_installed" || !strings.Contains(dpiMod.Author, "Flowseal") || !strings.Contains(dpiMod.Author, "bol-van") || !strings.Contains(dpiMod.Author, "basil00") {
		t.Fatalf("unexpected DPI-Direct module info before install: %+v", dpiMod)
	}

	// Simulate installed Flowseal/zapret component with version.json.
	zBin := filepath.Join(dataDir, "zapret", "bin")
	if err := os.MkdirAll(zBin, 0755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(zBin, "winws.exe"), []byte("MZ"), 0644)
	_ = os.WriteFile(filepath.Join(zBin, "WinDivert64.sys"), []byte("MZ"), 0644)
	metaRaw, _ := json.Marshal(ZapretComponentMeta{Version: "1.10.4", StrategiesCount: 22})
	_ = os.WriteFile(filepath.Join(dataDir, "zapret", zapretVersionFileName), metaRaw, 0644)

	about2 := app.GetAboutInfo()
	dpiMod2 := about2.Modules[len(about2.Modules)-1]
	if dpiMod2.Status != "installed" || dpiMod2.Version != "v1.10.4" {
		t.Fatalf("expected live DPI-Direct version v1.10.4 installed, got %+v", dpiMod2)
	}
}

func TestAppUpdateCheckAndChecksumVerification(t *testing.T) {
	statusCode := http.StatusOK
	tag := "v1.1.0"
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if statusCode == http.StatusNotFound {
			http.NotFound(w, r)
			return
		}
		rel := ghLatestRelease{
			TagName:     tag,
			Name:        "Z Open " + tag,
			HTMLURL:     srv.URL + "/releases/" + tag,
			PublishedAt: "2026-12-01T18:00:00Z",
			Body:        "New release " + tag,
			Assets: []ghReleaseAsset{
				{
					Name:               "Z-Open-Setup.exe",
					Size:               39000000,
					BrowserDownloadURL: srv.URL + "/download/Z-Open-Setup.exe",
				},
				{
					Name:               "SHA256SUMS.txt",
					Size:               128,
					BrowserDownloadURL: srv.URL + "/download/SHA256SUMS.txt",
				},
			},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(rel)
	}))
	defer srv.Close()

	dataDir := t.TempDir()
	app, err := NewNexusApp(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	app.appReleaseAPI = srv.URL + "/latest"

	// 1. Newer upstream release v1.1.0 -> UpdateAvailable=true.
	upd, err := app.CheckAppUpdate()
	if err != nil {
		t.Fatalf("CheckAppUpdate(v1.1.0) failed: %v", err)
	}
	if !upd.UpdateAvailable || upd.AssetName != "Z-Open-Setup.exe" || upd.ChecksumsURL == "" {
		t.Fatalf("expected UpdateAvailable=true for v1.1.0, got %+v", upd)
	}

	// 2. Current version v1.0.0 -> UpdateAvailable=false.
	tag = "v1.0.0"
	upd2, err := app.CheckAppUpdate()
	if err != nil {
		t.Fatalf("CheckAppUpdate(v1.0.0) failed: %v", err)
	}
	if upd2.UpdateAvailable {
		t.Fatalf("expected UpdateAvailable=false for v1.0.0, got %+v", upd2)
	}

	// 3. Private or unpublished repo (HTTP 404) -> PrivateOrMissing=true, err == nil.
	statusCode = http.StatusNotFound
	upd3, err := app.CheckAppUpdate()
	if err != nil {
		t.Fatalf("expected graceful nil error on 404 private repo, got: %v", err)
	}
	if !upd3.PrivateOrMissing || upd3.UpdateAvailable {
		t.Fatalf("expected PrivateOrMissing=true on 404, got %+v", upd3)
	}

	// 4. SHA256SUMS verification.
	sums := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  Z-Open-Setup.exe\n"
	if err := verifyReleaseChecksum(sums, "Z-Open-Setup.exe", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"); err != nil {
		t.Fatalf("expected checksum verification to pass, got: %v", err)
	}
	if err := verifyReleaseChecksum(sums, "Z-Open-Setup.exe", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"); err == nil {
		t.Fatal("expected mismatch error for wrong SHA-256")
	}
}
