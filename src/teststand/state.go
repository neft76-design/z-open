package main

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

const TotalSteps = 11

// StepDef describes one numbered verification step shown in the UI list.
type StepDef struct {
	ID          int
	Title       string
	Description string
}

var StepDefs = []StepDef{
	{ID: 0, Title: "0. Подготовка стенда и ключей", Description: "Проверка целостности бинарников (SHA-256), сбор сведений об ОС/HVCI/Wi-Fi, запечатывание VPN-ключей и валидация конфигураций."},
	{ID: 1, Title: "1. Статический барьер WFP до туннеля", Description: "Проверка fail-closed блокировки Пула 1 (x64 и x86) до запуска туннеля при работающем обычном интернете (DIRECT)."},
	{ID: 2, Title: "2. Служба, Пул 1 и Пул 2 (DIRECT)", Description: "Запуск службы SNCNetworkController, автоподхват x64/x86/дочерних процессов/WSASendMsg/GetAddrInfoExW и проверка разделения трафика."},
	{ID: 3, Title: "3. Браузер Microsoft Edge (HTTP и HTTPS)", Description: "Запуск настоящего Edge со штатной песочницей и автоподхватом: проверка выхода через SNC-Pool1-TUN."},
	{ID: 4, Title: "4. Многопуловость D28 (2 TUN + Direct + IPC)", Description: "Одновременная работа SNC-Pool1-TUN и SNC-Pool2-TUN, изоляция с DIRECT и управление пулами по Named Pipe."},
	{ID: 5, Title: "5. Аварийное падение xray.exe и перезапуск", Description: "Принудительная остановка xray.exe -> контроль отзыва TUN (fail-closed) и автоматического перезапуска."},
	{ID: 6, Title: "6. [Интерактивно] Обрыв и смена Wi-Fi / сети", Description: "Отключение сети (проверка блокировки утечки), подключение к другой сети Wi-Fi и проверка восстановления."},
	{ID: 7, Title: "7. [Интерактивно] Сон / гибернация Windows", Description: "Перевод ПК в сон или гибернацию, пробуждение и проверка автоматического восстановления туннеля и WFP."},
	{ID: 8, Title: "8. [Интерактивно] Проверка окна и трея snc-ui.exe", Description: "Запуск панели управления snc-ui.exe, визуальный чек-лист кнопок, статусов и сворачивания в трей."},
	{ID: 9, Title: "9. [Перезагрузка] Автозапуск до входа (T10)", Description: "Проверка автозапуска службы и барьеров после полной перезагрузки Windows (сохраняет состояние между запусками)."},
	{ID: 10, Title: "10. Чистое удаление службы и WFP-барьеров", Description: "Удаление SNCNetworkController и только SNC-фильтров WFP (MpsSvc остаётся Running), возврат обычной сети."},
}

// StepMeta stores completion badge and summary for one step.
type StepMeta struct {
	Status    string `json:"status"` // pending | running | pass | fail | skip
	Summary   string `json:"summary,omitempty"`
	UpdatedAt string `json:"updated_at,omitempty"`
}

// ManifestEntry records SHA-256 verification of one binary in bin/.
type ManifestEntry struct {
	File     string `json:"file"`
	Expected string `json:"expected"`
	Actual   string `json:"actual"`
	Match    bool   `json:"match"`
}

// SessionState persists non-secret session metadata across Windows reboots.
type SessionState struct {
	SessionID         string   `json:"session_id"`
	LabDir            string   `json:"lab_dir"`
	SensitiveIPs      []string `json:"sensitive_ips,omitempty"`
	PreRebootWallUnix int64    `json:"pre_reboot_wall_unix,omitempty"`
	Pool2Configured   bool     `json:"pool2_configured"`
	Vpn1ServerIPs     []string `json:"vpn1_server_ips,omitempty"`
	Vpn1Port          uint16   `json:"vpn1_port,omitempty"`
	Vpn2ServerIPs     []string `json:"vpn2_server_ips,omitempty"`
	Vpn2Port          uint16   `json:"vpn2_port,omitempty"`
	HasEdge           bool     `json:"has_edge"`
	EdgePath          string   `json:"edge_path,omitempty"`
	Key1Redacted      string   `json:"key1_redacted,omitempty"`
	Key2Redacted      string   `json:"key2_redacted,omitempty"`
}

// StandReport is the secret-free structured JSON journal exported to the user/agent.
type StandReport struct {
	SessionID        string           `json:"session_id"`
	CreatedAt        string           `json:"created_at"`
	LastUpdatedAt    string           `json:"last_updated_at"`
	Steps            map[int]StepMeta `json:"steps"`
	Preflight        any              `json:"preflight,omitempty"`
	Test01Barrier    any              `json:"test01_barrier,omitempty"`
	Test02Service    any              `json:"test02_service,omitempty"`
	Test03Edge       any              `json:"test03_edge,omitempty"`
	Test04MultiPool  any              `json:"test04_multipool,omitempty"`
	Test05XrayCrash  any              `json:"test05_xray_crash,omitempty"`
	Test06WifiSwitch any              `json:"test06_wifi_switch,omitempty"`
	Test07SleepWake  any              `json:"test07_sleep_wake,omitempty"`
	Test08UI         any              `json:"test08_ui_checklist,omitempty"`
	Test09RebootT10  any              `json:"test09_reboot_t10,omitempty"`
	Test10Uninstall  any              `json:"test10_uninstall,omitempty"`
	Notes            []string         `json:"notes,omitempty"`
}

// JournalManager thread-safely persists session state, structured JSON report, and TXT log.
type JournalManager struct {
	mu       sync.Mutex
	logsDir  string
	State    SessionState
	Report   StandReport
	logLines []string
}

var uriRedactor = regexp.MustCompile(`(?i)(vless|trojan|ss)://[^\s"'<>]+`)

// SanitizeText scrubs VPN URIs and any sensitive server IPv4 addresses before logging.
func SanitizeText(text string, sensitiveIPs []string) string {
	if text == "" {
		return ""
	}
	out := uriRedactor.ReplaceAllString(text, `$1://[redacted]`)
	for _, ip := range sensitiveIPs {
		trimmed := strings.TrimSpace(ip)
		if trimmed == "" || trimmed == "127.0.0.1" {
			continue
		}
		re := regexp.MustCompile(`\b` + regexp.QuoteMeta(trimmed) + `\b`)
		out = re.ReplaceAllString(out, "[redacted-ip]")
	}
	return out
}

// Sha256Hex returns lowercase SHA-256 hex digest of trimmed input.
func Sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(s)))
	return hex.EncodeToString(sum[:])
}

// NewOrLoadJournal restores an unfinished session (for reboot Test 9) or starts a fresh one.
func NewOrLoadJournal(logsDir, defaultLabDir string) (*JournalManager, error) {
	if err := os.MkdirAll(logsDir, 0755); err != nil {
		return nil, err
	}
	jm := &JournalManager{logsDir: logsDir}
	statePath := filepath.Join(logsDir, "session-state.json")
	if raw, err := os.ReadFile(statePath); err == nil {
		var st SessionState
		if json.Unmarshal(raw, &st) == nil && st.SessionID != "" {
			repPath := filepath.Join(logsDir, fmt.Sprintf("snc-physical-report-%s.json", st.SessionID))
			if repRaw, rErr := os.ReadFile(repPath); rErr == nil {
				var rep StandReport
				if json.Unmarshal(repRaw, &rep) == nil {
					if rep.Steps == nil {
						rep.Steps = make(map[int]StepMeta)
					}
					jm.State = st
					jm.Report = rep
					logPath := filepath.Join(logsDir, fmt.Sprintf("snc-physical-log-%s.txt", st.SessionID))
					if logRaw, lErr := os.ReadFile(logPath); lErr == nil {
						lines := strings.Split(strings.ReplaceAll(string(logRaw), "\r\n", "\n"), "\n")
						for _, ln := range lines {
							if strings.TrimSpace(ln) != "" {
								jm.logLines = append(jm.logLines, ln)
							}
						}
					}
					return jm, nil
				}
			}
		}
	}

	sid := fmt.Sprintf("%x", time.Now().UnixNano())
	if len(sid) > 12 {
		sid = sid[len(sid)-12:]
	}
	now := time.Now().Format(time.RFC3339)
	jm.State = SessionState{
		SessionID: sid,
		LabDir:    defaultLabDir,
		Vpn1Port:  443,
		Vpn2Port:  443,
	}
	jm.Report = StandReport{
		SessionID:     sid,
		CreatedAt:     now,
		LastUpdatedAt: now,
		Steps:         make(map[int]StepMeta),
	}
	for _, sd := range StepDefs {
		jm.Report.Steps[sd.ID] = StepMeta{Status: "pending"}
	}
	if err := jm.SaveLocked(); err != nil {
		return nil, err
	}
	return jm, nil
}

func (j *JournalManager) ReportPath() string {
	return filepath.Join(j.logsDir, fmt.Sprintf("snc-physical-report-%s.json", j.State.SessionID))
}

func (j *JournalManager) LogPath() string {
	return filepath.Join(j.logsDir, fmt.Sprintf("snc-physical-log-%s.txt", j.State.SessionID))
}

func (j *JournalManager) StatePath() string {
	return filepath.Join(j.logsDir, "session-state.json")
}

// AddSensitiveIP registers an IPv4 that must be redacted from logs.
func (j *JournalManager) AddSensitiveIP(ip string) {
	j.mu.Lock()
	defer j.mu.Unlock()
	t := strings.TrimSpace(ip)
	if t == "" {
		return
	}
	for _, existing := range j.State.SensitiveIPs {
		if existing == t {
			return
		}
	}
	j.State.SensitiveIPs = append(j.State.SensitiveIPs, t)
	_ = j.SaveLocked()
}

// Log appends a sanitized timestamped message to the persistent TXT log and memory ring.
func (j *JournalManager) Log(msg string) {
	j.mu.Lock()
	defer j.mu.Unlock()
	clean := SanitizeText(msg, j.State.SensitiveIPs)
	line := fmt.Sprintf("[%s] %s", time.Now().Format("15:04:05"), clean)
	j.logLines = append(j.logLines, line)
	if len(j.logLines) > 500 {
		j.logLines = j.logLines[len(j.logLines)-500:]
	}
	f, err := os.OpenFile(j.LogPath(), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err == nil {
		_, _ = f.WriteString(line + "\r\n")
		_ = f.Close()
	}
}

// SetStepMeta updates a step status and persists the JSON report.
func (j *JournalManager) SetStepMeta(stepID int, status, summary string) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.Report.Steps == nil {
		j.Report.Steps = make(map[int]StepMeta)
	}
	j.Report.Steps[stepID] = StepMeta{
		Status:    status,
		Summary:   SanitizeText(summary, j.State.SensitiveIPs),
		UpdatedAt: time.Now().Format(time.RFC3339),
	}
	_ = j.SaveLocked()
}

// SnapshotSteps returns a copy of current step metadata and rendered log text for Win32 UI.
func (j *JournalManager) SnapshotSteps() (map[int]StepMeta, string, SessionState) {
	j.mu.Lock()
	defer j.mu.Unlock()
	cp := make(map[int]StepMeta, len(j.Report.Steps))
	for k, v := range j.Report.Steps {
		cp[k] = v
	}
	return cp, strings.Join(j.logLines, "\r\n"), j.State
}

func (j *JournalManager) Save() error {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.SaveLocked()
}

func (j *JournalManager) SaveLocked() error {
	j.Report.LastUpdatedAt = time.Now().Format(time.RFC3339)
	sb, err := json.MarshalIndent(j.State, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(j.StatePath(), sb, 0600); err != nil {
		return err
	}
	rb, err := json.MarshalIndent(j.Report, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(j.ReportPath(), rb, 0644)
}

// ExportReportZip packages ONLY the secret-free JSON report and TXT log into zipPath.
func (j *JournalManager) ExportReportZip(zipPath string) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if err := j.SaveLocked(); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(zipPath), 0755); err != nil {
		return err
	}
	out, err := os.Create(zipPath)
	if err != nil {
		return err
	}
	defer out.Close()

	zw := zip.NewWriter(out)
	for _, srcPath := range []string{j.ReportPath(), j.LogPath()} {
		if _, stErr := os.Stat(srcPath); stErr != nil {
			continue
		}
		if err := addFileToZip(zw, srcPath, filepath.Base(srcPath)); err != nil {
			_ = zw.Close()
			return err
		}
	}
	return zw.Close()
}

func addFileToZip(zw *zip.Writer, srcPath, entryName string) error {
	f, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer f.Close()
	w, err := zw.Create(entryName)
	if err != nil {
		return err
	}
	_, err = io.Copy(w, f)
	return err
}

// VerifyManifest verifies SHA-256 digests of all files listed in MANIFEST_SHA256.txt inside binDir.
func VerifyManifest(manifestPath, binDir string) ([]ManifestEntry, error) {
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		return nil, fmt.Errorf("не найден файл контрольных сумм %s: %w", manifestPath, err)
	}
	var entries []ManifestEntry
	allOk := true
	lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
	for _, ln := range lines {
		ln = strings.TrimSpace(ln)
		if ln == "" {
			continue
		}
		fields := strings.Fields(ln)
		if len(fields) < 2 {
			continue
		}
		exp := strings.ToLower(fields[0])
		name := strings.TrimPrefix(fields[1], "*")
		actual, err := hashFileSha256(filepath.Join(binDir, name))
		if err != nil {
			actual = "MISSING"
		}
		match := (actual == exp)
		if !match {
			allOk = false
		}
		entries = append(entries, ManifestEntry{
			File:     name,
			Expected: exp,
			Actual:   actual,
			Match:    match,
		})
	}
	if len(entries) == 0 {
		return nil, fmt.Errorf("манифест %s пуст", manifestPath)
	}
	if !allOk {
		return entries, fmt.Errorf("контрольная сумма одного или нескольких бинарников в bin\\ не совпадает")
	}
	return entries, nil
}

func hashFileSha256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
