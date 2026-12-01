package main

import (
	"archive/zip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSanitizeText_ScrubsURIsAndIPs(t *testing.T) {
	in := `link="vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?type=xhttp#secret" ip=203.0.113.10 trojan://pw@example.com:443 local=10.240.0.2`
	out := SanitizeText(in, []string{"203.0.113.10"})
	if strings.Contains(out, "11111111") || strings.Contains(out, "203.0.113.10") || strings.Contains(out, "pw@example.com") {
		t.Fatalf("SanitizeText leaked secret or IP: %s", out)
	}
	if !strings.Contains(out, "10.240.0.2") || !strings.Contains(out, "[redacted]") || !strings.Contains(out, "[redacted-ip]") {
		t.Fatalf("unexpected sanitized output: %s", out)
	}
}

func TestVerifyManifest_PassAndMismatch(t *testing.T) {
	tmp := t.TempDir()
	binDir := filepath.Join(tmp, "bin")
	if err := os.MkdirAll(binDir, 0755); err != nil {
		t.Fatal(err)
	}
	sample := filepath.Join(binDir, "app.exe")
	if err := os.WriteFile(sample, []byte("hello-snc"), 0644); err != nil {
		t.Fatal(err)
	}
	sum, err := hashFileSha256(sample)
	if err != nil {
		t.Fatal(err)
	}
	manPath := filepath.Join(tmp, "MANIFEST_SHA256.txt")
	if err := os.WriteFile(manPath, []byte(sum+"  app.exe\r\n"), 0644); err != nil {
		t.Fatal(err)
	}

	entries, err := VerifyManifest(manPath, binDir)
	if err != nil || len(entries) != 1 || !entries[0].Match {
		t.Fatalf("expected VerifyManifest pass, got entries=%+v err=%v", entries, err)
	}

	if err := os.WriteFile(sample, []byte("tampered"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyManifest(manPath, binDir); err == nil {
		t.Fatalf("expected VerifyManifest failure on tampered file")
	}
}

func TestSessionSaveReloadAndExportZip(t *testing.T) {
	logsDir := filepath.Join(t.TempDir(), "logs")
	jm, err := NewOrLoadJournal(logsDir, `C:\Lab`)
	if err != nil {
		t.Fatalf("NewOrLoadJournal failed: %v", err)
	}
	jm.AddSensitiveIP("203.0.113.42")
	jm.Log("probe server=203.0.113.42 uri=vless://abc@203.0.113.42:443")
	jm.SetStepMeta(0, "pass", "Preflight OK 203.0.113.42")

	// Reload from disk (simulating reboot resume).
	jm2, err := NewOrLoadJournal(logsDir, `C:\Lab`)
	if err != nil {
		t.Fatalf("reload NewOrLoadJournal failed: %v", err)
	}
	if jm2.State.SessionID != jm.State.SessionID || jm2.Report.Steps[0].Status != "pass" {
		t.Fatalf("session state mismatch after reload: %+v / %+v", jm2.State, jm2.Report.Steps[0])
	}
	if strings.Contains(jm2.Report.Steps[0].Summary, "203.0.113.42") {
		t.Fatalf("step summary leaked sensitive IP: %s", jm2.Report.Steps[0].Summary)
	}

	zipPath := filepath.Join(t.TempDir(), "export.zip")
	if err := jm2.ExportReportZip(zipPath); err != nil {
		t.Fatalf("ExportReportZip failed: %v", err)
	}
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		t.Fatalf("zip.OpenReader failed: %v", err)
	}
	defer zr.Close()
	if len(zr.File) != 2 {
		t.Fatalf("expected 2 files (json + txt) in ZIP, got %d", len(zr.File))
	}
	for _, f := range zr.File {
		if f.Name == "session-state.json" {
			t.Fatalf("ExportReportZip must never include session-state.json")
		}
	}
}

func TestResolveHostIPv4Timeout_LiteralFastPath(t *testing.T) {
	start := time.Now()
	ips, err := resolveHostIPv4Timeout("203.0.113.10", 2*time.Second)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(ips) != 1 || ips[0] != "203.0.113.10" {
		t.Fatalf("unexpected IPs: %v", ips)
	}
	if time.Since(start) > 500*time.Millisecond {
		t.Fatalf("literal IP resolution took too long: %v", time.Since(start))
	}
}

func TestProcessAndSealKey_InvalidURIFailsFast(t *testing.T) {
	tmp := t.TempDir()
	jm, err := NewOrLoadJournal(filepath.Join(tmp, "logs"), filepath.Join(tmp, "lab"))
	if err != nil {
		t.Fatal(err)
	}
	r := NewStandRunner(tmp, filepath.Join(tmp, "missing-bin"), jm, nil)
	start := time.Now()
	if _, err := r.ProcessAndSealKey(1, "not-a-valid-uri"); err == nil {
		t.Fatalf("expected error for invalid URI")
	}
	if time.Since(start) > 500*time.Millisecond {
		t.Fatalf("invalid URI check took too long: %v", time.Since(start))
	}
}

func TestEncodeWin32Filter_DoesNotPanicAndDoubleNulTerminates(t *testing.T) {
	f := encodeWin32Filter("ZIP Archives (*.zip)", "*.zip", "All Files (*.*)", "*.*")
	if len(f) < 4 {
		t.Fatalf("encoded filter too short: %d", len(f))
	}
	if f[len(f)-1] != 0 || f[len(f)-2] != 0 {
		t.Fatalf("encoded filter must end with double NUL, got tail=%v", f[len(f)-2:])
	}
}

func TestFormatEdgeBatchScript(t *testing.T) {
	s1 := buildEdgeBatchScript(`C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`, `C:\Temp\Edge`, "https://api.ipify.org/", `C:\Temp\Edge\out.txt`, `C:\Temp\Edge\err.txt`, false)
	if !strings.Contains(s1, `"--user-data-dir=C:\Temp\Edge"`) || !strings.Contains(s1, `--dump-dom "https://api.ipify.org/"`) || strings.Contains(s1, "--do-not-de-elevate") {
		t.Fatalf("unexpected batch script without de-elevate flag: %s", s1)
	}
	s2 := buildEdgeBatchScript(`C:\Edge\msedge.exe`, `C:\Temp\Edge`, "http://api.ipify.org/", `C:\Temp\Edge\out.txt`, `C:\Temp\Edge\err.txt`, true)
	if !strings.Contains(s2, "--do-not-de-elevate") {
		t.Fatalf("expected --do-not-de-elevate in fallback batch script: %s", s2)
	}
}

func TestServiceQueryLeastPrivilege_BFEAndMpsSvc(t *testing.T) {
	if !serviceExists("BFE") {
		t.Fatalf("expected Windows Base Filtering Engine (BFE) service to exist via SERVICE_QUERY_STATUS")
	}
	if serviceExists("SNC_NonExistent_Service_Check") {
		t.Fatalf("unexpectedly found non-existent service")
	}
	if !serviceExists("MpsSvc") {
		t.Fatalf("expected Windows Firewall (MpsSvc) service to be queryable via SERVICE_QUERY_STATUS")
	}
	if !isServiceRunning("MpsSvc") {
		t.Logf("MpsSvc queried cleanly via SERVICE_QUERY_STATUS (currently not Running)")
	}
}
