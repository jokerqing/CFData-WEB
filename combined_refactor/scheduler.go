package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const schedulerTimezone = "Asia/Shanghai"
const scheduleRecoveryMaxAge = 75 * time.Minute
const scheduleNextSlotMinGap = 12 * time.Minute

type scheduleConfig struct {
	Enabled       bool          `json:"enabled"`
	Times         []string      `json:"times"`
	Timezone      string        `json:"timezone"`
	Mode          string        `json:"mode"`
	IPType        int           `json:"ipType"`
	Threads       int           `json:"threads"`
	Port          int           `json:"port"`
	Delay         int           `json:"delay"`
	ScanMode      string        `json:"scanMode"`
	SpeedMin      float64       `json:"speedMin"`
	SpeedLimit    int           `json:"speedLimit"`
	LossMax       float64       `json:"lossMax"`
	SpeedURL      string        `json:"speedURL"`
	TargetDC      string        `json:"targetDC"`
	SourceURLs    []string      `json:"sourceURLs,omitempty"`
	FallbackPort  int           `json:"fallbackPort,omitempty"`
	SpeedTest     int           `json:"speedTest,omitempty"`
	EnableTLS     bool          `json:"enableTLS,omitempty"`
	ResultLimit   int           `json:"resultLimit,omitempty"`
	Compact       bool          `json:"compact,omitempty"`
	WSProbe       wsProbeConfig `json:"wsProbe,omitempty"`
	Format        string        `json:"format"`
	GitHubRepo    string        `json:"githubRepo"`
	GitHubBranch  string        `json:"githubBranch"`
	GitHubPath    string        `json:"githubPath"`
	GitHubMessage string        `json:"githubMessage"`
}

type scheduleSaveRequest struct {
	Config scheduleConfig `json:"config"`
	Token  string         `json:"token"`
}

type scheduleRunState struct {
	Schema              int    `json:"schema"`
	SlotKey             string `json:"slotKey"`
	SlotUnix            int64  `json:"slotUnix"`
	Status              string `json:"status"`
	Phase               string `json:"phase,omitempty"`
	Attempt             int    `json:"attempt"`
	StartedAt           int64  `json:"startedAt"`
	UpdatedAt           int64  `json:"updatedAt"`
	InterruptedAt       int64  `json:"interruptedAt,omitempty"`
	InterruptReason     string `json:"interruptReason,omitempty"`
	LastError           string `json:"lastError,omitempty"`
	PublishedGeneration int64  `json:"publishedGeneration,omitempty"`
	BinarySHA256        string `json:"binarySha256,omitempty"`
}

type scheduleRuntime struct {
	mu              sync.Mutex
	config          scheduleConfig
	running         bool
	stopping        bool
	activeSlot      string
	activeSlotUnix  int64
	activePhase     string
	activeAttempt   int
	activeStartedAt int64
	activeCancel    context.CancelFunc
	doneCh          chan struct{}
	lastRun         time.Time
	lastSuccess     time.Time
	lastError       string
	lastTriggerKey  string
	tokenConfigured bool
}

var officialScheduler scheduleRuntime

func defaultScheduleConfig() scheduleConfig {
	return scheduleConfig{
		Enabled: false, Times: []string{"02:00", "14:00"}, Timezone: schedulerTimezone, Mode: "official",
		IPType: 4, Threads: 100, Port: 443, Delay: 500, ScanMode: scanModeTCPing,
		SpeedMin: 0.1, SpeedLimit: 5, LossMax: 0, SpeedURL: autoSpeedURLValue,
		Format: "txt", GitHubBranch: "main", GitHubPath: "results/ip.txt",
		GitHubMessage: "scheduled cfdata qualified results",
	}
}

func schedulerBaseDir() string {
	executable, err := os.Executable()
	if err == nil && strings.TrimSpace(executable) != "" {
		return filepath.Dir(executable)
	}
	return filepath.Dir(os.Args[0])
}

func schedulerConfigPath() string { return filepath.Join(schedulerBaseDir(), "cfdata-schedule.json") }
func schedulerTokenPath() string  { return filepath.Join(schedulerBaseDir(), "cfdata-schedule.token") }
func schedulerStatePath() string {
	return filepath.Join(schedulerBaseDir(), "cfdata-schedule-state.json")
}

func loadScheduleRunState(path string) (scheduleRunState, bool) {
	var st scheduleRunState
	raw, err := os.ReadFile(path)
	if err != nil || json.Unmarshal(raw, &st) != nil || strings.TrimSpace(st.SlotKey) == "" {
		return scheduleRunState{}, false
	}
	return st, true
}

func saveScheduleRunState(path string, st scheduleRunState) {
	assertNotProductionPathInTests(path)
	st.Schema = 1
	st.UpdatedAt = time.Now().Unix()
	st.BinarySHA256 = selfBinarySHA256()
	dir := filepath.Dir(path)
	if os.MkdirAll(dir, 0755) != nil {
		return
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return
	}
	tmp, err := os.CreateTemp(dir, ".sched-state-*")
	if err != nil {
		return
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err = tmp.Write(data); err == nil {
		err = tmp.Sync()
	}
	if ce := tmp.Close(); err == nil {
		err = ce
	}
	if err != nil {
		return
	}
	_ = os.Chmod(name, 0600)
	_ = os.Rename(name, path)
}

func readPublishedManifestMeta(dir string) (int64, string) {
	raw, err := os.ReadFile(filepath.Join(dir, "cfdata-proxy-quality.json"))
	if err != nil {
		return 0, ""
	}
	var doc struct {
		GeneratedAt  int64  `json:"generatedAt"`
		ScheduleSlot string `json:"scheduleSlot"`
	}
	if json.Unmarshal(raw, &doc) != nil {
		return 0, ""
	}
	return doc.GeneratedAt, strings.TrimSpace(doc.ScheduleSlot)
}

func updateActiveSchedulePhase(phase string) {
	officialScheduler.mu.Lock()
	if !officialScheduler.running || officialScheduler.activeSlot == "" {
		officialScheduler.mu.Unlock()
		return
	}
	officialScheduler.activePhase = phase
	st := scheduleRunState{
		SlotKey:   officialScheduler.activeSlot,
		SlotUnix:  officialScheduler.activeSlotUnix,
		Status:    "in_flight",
		Phase:     phase,
		Attempt:   officialScheduler.activeAttempt,
		StartedAt: officialScheduler.activeStartedAt,
	}
	officialScheduler.mu.Unlock()
	saveScheduleRunState(schedulerStatePath(), st)
}

func shutdownScheduler(reason string, timeout time.Duration) {
	heartbeatMeasurementLedger(time.Now())
	officialScheduler.mu.Lock()
	officialScheduler.stopping = true
	cancel := officialScheduler.activeCancel
	doneCh := officialScheduler.doneCh
	running := officialScheduler.running
	officialScheduler.mu.Unlock()
	if !running || cancel == nil {
		return
	}
	cancel()
	if doneCh != nil && timeout > 0 {
		select {
		case <-doneCh:
		case <-time.After(timeout):
		}
	}
}

func evaluateInterruptedScheduleRecovery(cfg scheduleConfig, baseDir string, now time.Time) (bool, scheduleRunState) {
	statePath := filepath.Join(baseDir, "cfdata-schedule-state.json")
	st, ok := loadScheduleRunState(statePath)
	if !ok || (st.Status != "interrupted" && st.Status != "in_flight") {
		return false, st
	}
	if st.Status == "in_flight" {
		st.Status = "interrupted"
		st.InterruptedAt = now.Unix()
		if st.InterruptReason == "" {
			st.InterruptReason = "unclean_container_or_process_restart"
		}
	}
	pubGen, pubSlot := readPublishedManifestMeta(baseDir)
	if st.PublishedGeneration > 0 || (pubSlot != "" && pubSlot == st.SlotKey) || (st.SlotUnix > 0 && pubGen >= st.SlotUnix) {
		st.Status = "published"
		if st.PublishedGeneration == 0 {
			st.PublishedGeneration = pubGen
		}
		saveScheduleRunState(statePath, st)
		fmt.Printf("[schedule] 中断批次 %s 已存在对应发布清单(gen=%d)，按代次去重跳过重复执行\n", st.SlotKey, st.PublishedGeneration)
		return false, st
	}
	slotTime := time.Unix(st.SlotUnix, 0)
	age := now.Sub(slotTime)
	nextRun := nextScheduledRun(cfg, now)
	untilNext := time.Duration(1<<62 - 1)
	if !nextRun.IsZero() {
		untilNext = nextRun.Sub(now)
	}
	if !cfg.Enabled || st.Attempt >= 2 || age < -time.Minute || age > scheduleRecoveryMaxAge || untilNext < scheduleNextSlotMinGap {
		st.Status = "abandoned_stale"
		st.InterruptReason = strings.Trim(st.InterruptReason+";outside_fresh_recovery_window", ";")
		saveScheduleRunState(statePath, st)
		fmt.Printf("[schedule] 中断批次 %s 超出新鲜恢复窗口或临近下一排期(age=%v untilNext=%v attempt=%d)，保留旧池兜底\n",
			st.SlotKey, age.Round(time.Second), untilNext.Round(time.Second), st.Attempt)
		return false, st
	}
	saveScheduleRunState(statePath, st)
	return true, st
}

func scheduledGitHubToken(cfg scheduleConfig) string {
	token, _ := loadGitHubTokenForFullRepo(cfg.GitHubRepo)
	if token != "" {
		return token
	}
	legacyToken, _ := os.ReadFile(schedulerTokenPath())
	token = strings.TrimSpace(string(legacyToken))
	if token == "" {
		return ""
	}
	if owner, repo, err := splitGitHubRepo(cfg.GitHubRepo); err == nil {
		_ = saveGitHubToken(owner, repo, token)
	}
	return token
}

func normalizeScheduleConfig(cfg scheduleConfig) (scheduleConfig, error) {
	if len(cfg.Times) == 0 {
		cfg.Times = []string{"02:00", "14:00"}
	}
	seen := map[string]bool{}
	times := make([]string, 0, len(cfg.Times))
	for _, raw := range cfg.Times {
		value := strings.TrimSpace(raw)
		parsed, err := time.Parse("15:04", value)
		if err != nil {
			return cfg, fmt.Errorf("无效执行时间 %q，请使用 HH:MM", value)
		}
		value = parsed.Format("15:04")
		if !seen[value] {
			seen[value] = true
			times = append(times, value)
		}
	}
	sort.Strings(times)
	cfg.Times = times
	cfg.Timezone = schedulerTimezone
	if cfg.Mode != "nsb" {
		cfg.Mode = "official"
	}
	if cfg.IPType != 4 && cfg.IPType != 6 {
		cfg.IPType = 4
	}
	if cfg.Threads <= 0 {
		cfg.Threads = 100
	}
	if cfg.Port <= 0 || cfg.Port > 65535 {
		cfg.Port = 443
	}
	if cfg.Delay < 0 {
		cfg.Delay = 0
	}
	if cfg.ScanMode != scanModeHTTPing {
		cfg.ScanMode = scanModeTCPing
	}
	if cfg.SpeedMin <= 0 {
		cfg.SpeedMin = 0.1
	}
	if cfg.SpeedLimit <= 0 {
		return cfg, errors.New("定时测速结果数量必须大于 0")
	}
	if cfg.LossMax < 0 || cfg.LossMax > 100 {
		return cfg, errors.New("最大丢包率必须在 0-100 之间")
	}
	if strings.TrimSpace(cfg.SpeedURL) == "" {
		cfg.SpeedURL = autoSpeedURLValue
	}
	if cfg.Mode == "nsb" {
		urls, err := parseNetworkSourceURLs(strings.Join(cfg.SourceURLs, "\n"))
		if err != nil {
			return cfg, fmt.Errorf("非标定时任务网络 URL 无效: %w", err)
		}
		cfg.SourceURLs = urls
		if cfg.FallbackPort <= 0 || cfg.FallbackPort > 65535 {
			if cfg.EnableTLS {
				cfg.FallbackPort = 443
			} else {
				cfg.FallbackPort = 80
			}
		}
		if cfg.SpeedTest <= 0 {
			return cfg, errors.New("非标定时测速并发必须大于 0")
		}
		if cfg.ResultLimit <= 0 {
			return cfg, errors.New("非标定时扫描合格数量必须大于 0")
		}
		wsProbe, err := normalizeWSProbeConfig(cfg.WSProbe)
		if err != nil {
			return cfg, err
		}
		cfg.WSProbe = wsProbe
	} else {
		cfg.SourceURLs = nil
		cfg.WSProbe = wsProbeConfig{}
	}
	cfg.Format = strings.ToLower(strings.TrimSpace(cfg.Format))
	if cfg.Format != "csv" {
		cfg.Format = "txt"
	}
	cfg.GitHubRepo = strings.Trim(strings.TrimSpace(cfg.GitHubRepo), "/")
	cfg.GitHubBranch = strings.TrimSpace(cfg.GitHubBranch)
	if cfg.GitHubBranch == "" {
		cfg.GitHubBranch = "main"
	}
	cfg.GitHubPath = strings.Trim(strings.TrimSpace(cfg.GitHubPath), "/")
	if cfg.GitHubPath == "" {
		cfg.GitHubPath = "results/ip." + cfg.Format
	}
	if !strings.HasSuffix(strings.ToLower(cfg.GitHubPath), "."+cfg.Format) {
		cfg.GitHubPath = strings.TrimSuffix(cfg.GitHubPath, filepath.Ext(cfg.GitHubPath)) + "." + cfg.Format
	}
	if strings.TrimSpace(cfg.GitHubMessage) == "" {
		cfg.GitHubMessage = "scheduled cfdata qualified results"
	}
	return cfg, nil
}

func loadScheduleConfig() scheduleConfig {
	cfg := defaultScheduleConfig()
	data, err := os.ReadFile(schedulerConfigPath())
	if err == nil {
		if unmarshalErr := json.Unmarshal(data, &cfg); unmarshalErr != nil {
			fmt.Printf("[schedule] 配置解析失败: %v\n", unmarshalErr)
		}
	}
	normalized, err := normalizeScheduleConfig(cfg)
	if err != nil {
		fmt.Printf("[schedule] 配置无效，已停用: %v\n", err)
		cfg.Enabled = false
		return cfg
	}
	return normalized
}

func saveSchedule(req scheduleSaveRequest) error {
	cfg, err := normalizeScheduleConfig(req.Config)
	if err != nil {
		return err
	}
	token := strings.TrimSpace(req.Token)
	parts := strings.Split(cfg.GitHubRepo, "/")
	if token != "" && len(parts) == 2 {
		if err := saveGitHubToken(parts[0], parts[1], token); err != nil {
			return err
		}
	}
	if token == "" {
		token = scheduledGitHubToken(cfg)
	}
	if cfg.Enabled && (len(parts) != 2 || parts[0] == "" || parts[1] == "" || token == "") {
		return errors.New("启用定时任务需要有效的 GitHub 仓库和 Token")
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(schedulerConfigPath(), data, 0o600); err != nil {
		return err
	}

	officialScheduler.mu.Lock()
	officialScheduler.config = cfg
	officialScheduler.tokenConfigured = token != ""
	officialScheduler.lastError = ""
	officialScheduler.mu.Unlock()
	return nil
}

func schedulerLocation() *time.Location {
	return time.FixedZone(schedulerTimezone, 8*60*60)
}

func nextScheduledRun(cfg scheduleConfig, now time.Time) time.Time {
	if !cfg.Enabled || len(cfg.Times) == 0 {
		return time.Time{}
	}
	localNow := now.In(schedulerLocation())
	var next time.Time
	for dayOffset := 0; dayOffset <= 1; dayOffset++ {
		day := localNow.AddDate(0, 0, dayOffset)
		for _, value := range cfg.Times {
			parsed, err := time.Parse("15:04", value)
			if err != nil {
				continue
			}
			candidate := time.Date(day.Year(), day.Month(), day.Day(), parsed.Hour(), parsed.Minute(), 0, 0, schedulerLocation())
			if !candidate.After(localNow) {
				continue
			}
			if next.IsZero() || candidate.Before(next) {
				next = candidate
			}
		}
	}
	return next
}

func scheduleSnapshot() map[string]interface{} {
	officialScheduler.mu.Lock()
	defer officialScheduler.mu.Unlock()
	nextRun := nextScheduledRun(officialScheduler.config, time.Now())
	return map[string]interface{}{
		"config": officialScheduler.config, "running": officialScheduler.running,
		"lastRun": formatScheduleTime(officialScheduler.lastRun), "lastSuccess": formatScheduleTime(officialScheduler.lastSuccess),
		"lastError": officialScheduler.lastError, "nextRun": formatScheduleTime(nextRun),
		"tokenConfigured": officialScheduler.tokenConfigured,
	}
}

func formatScheduleTime(value time.Time) string {
	if value.IsZero() {
		return ""
	}
	return value.In(schedulerLocation()).Format("2006-01-02 15:04:05")
}

func startScheduler() {
	officialScheduler.mu.Lock()
	officialScheduler.config = loadScheduleConfig()
	officialScheduler.tokenConfigured = scheduledGitHubToken(officialScheduler.config) != ""
	cfg := officialScheduler.config
	officialScheduler.mu.Unlock()
	heartbeatMeasurementLedger(time.Now())
	fmt.Printf("[schedule] enabled=%v times=%s timezone=%s\n", cfg.Enabled, strings.Join(cfg.Times, ","), schedulerTimezone)
	if shouldRecover, st := evaluateInterruptedScheduleRecovery(cfg, schedulerBaseDir(), time.Now()); shouldRecover {
		officialScheduler.mu.Lock()
		officialScheduler.lastTriggerKey = st.SlotKey
		officialScheduler.mu.Unlock()
		fmt.Printf("[schedule] 检测到上次在途中断批次 %s (phase=%s reason=%s)，启动去重恢复执行\n", st.SlotKey, st.Phase, st.InterruptReason)
		_ = startScheduledRunWithSlot("中断恢复", st.SlotKey, st.SlotUnix, st.Attempt+1)
	}
	safeGo("official-scheduler", nil, func() {
		ticker := time.NewTicker(15 * time.Second)
		defer ticker.Stop()
		lastHB := time.Now()
		for now := range ticker.C {
			if now.Sub(lastHB) >= 60*time.Second {
				heartbeatMeasurementLedger(now)
				lastHB = now
			}
			checkScheduledRun(now)
		}
	})
}

func checkScheduledRun(now time.Time) {
	localNow := now.In(schedulerLocation())
	minute := localNow.Format("15:04")
	triggerKey := localNow.Format("2006-01-02 15:04")
	slotTime := time.Date(localNow.Year(), localNow.Month(), localNow.Day(), localNow.Hour(), localNow.Minute(), 0, 0, schedulerLocation())
	officialScheduler.mu.Lock()
	cfg := officialScheduler.config
	shouldRun := cfg.Enabled && !officialScheduler.running && !officialScheduler.stopping && officialScheduler.lastTriggerKey != triggerKey
	matched := false
	for _, value := range cfg.Times {
		if value == minute {
			matched = true
			break
		}
	}
	if shouldRun && matched {
		officialScheduler.lastTriggerKey = triggerKey
	}
	officialScheduler.mu.Unlock()
	if shouldRun && matched {
		_ = startScheduledRunWithSlot("定时触发", triggerKey, slotTime.Unix(), 1)
	}
}

func startScheduledRun(reason string) error {
	now := time.Now().In(schedulerLocation())
	return startScheduledRunWithSlot(reason, now.Format("2006-01-02 15:04:05"), now.Unix(), 1)
}

func startScheduledRunWithSlot(reason, slotKey string, slotUnix int64, attempt int) error {
	baseDir := schedulerBaseDir()
	pubGen, pubSlot := readPublishedManifestMeta(baseDir)
	if slotKey != "" && pubSlot == slotKey {
		fmt.Printf("[schedule] 批次 %s 已发布清单(gen=%d)，跳过重复触发\n", slotKey, pubGen)
		return nil
	}
	if anyTaskRunning() {
		officialScheduler.mu.Lock()
		officialScheduler.lastError = reason + "失败：已有任务正在运行"
		officialScheduler.mu.Unlock()
		return errors.New("已有任务正在运行，请等待完成后再试")
	}
	officialScheduler.mu.Lock()
	if officialScheduler.running || officialScheduler.stopping {
		officialScheduler.mu.Unlock()
		return errors.New("定时任务已经在运行")
	}
	cfg := officialScheduler.config
	runCtx, runCancel := context.WithCancel(context.Background())
	doneCh := make(chan struct{})
	startedUnix := time.Now().Unix()
	if attempt <= 0 {
		attempt = 1
	}
	officialScheduler.running = true
	officialScheduler.activeSlot = slotKey
	officialScheduler.activeSlotUnix = slotUnix
	officialScheduler.activePhase = "init"
	officialScheduler.activeAttempt = attempt
	officialScheduler.activeStartedAt = startedUnix
	officialScheduler.activeCancel = runCancel
	officialScheduler.doneCh = doneCh
	officialScheduler.lastRun = time.Now()
	officialScheduler.lastError = ""
	officialScheduler.mu.Unlock()

	saveScheduleRunState(schedulerStatePath(), scheduleRunState{
		SlotKey:   slotKey,
		SlotUnix:  slotUnix,
		Status:    "in_flight",
		Phase:     "init",
		Attempt:   attempt,
		StartedAt: startedUnix,
	})

	safeGo("scheduled-run", nil, func() {
		defer close(doneCh)
		defer runCancel()
		pubGenOut, err := runScheduledTaskWithContext(runCtx, cfg, slotKey)
		interrupted := runCtx.Err() != nil

		officialScheduler.mu.Lock()
		phase := officialScheduler.activePhase
		stopping := officialScheduler.stopping
		officialScheduler.running = false
		officialScheduler.activeCancel = nil
		officialScheduler.activeSlot = ""
		if interrupted || stopping {
			intReason := "signal_or_shutdown_during_" + firstNonEmpty(phase, "scan")
			officialScheduler.lastError = "在途任务已安全中断并记录: " + intReason
			officialScheduler.mu.Unlock()
			saveScheduleRunState(schedulerStatePath(), scheduleRunState{
				SlotKey:         slotKey,
				SlotUnix:        slotUnix,
				Status:          "interrupted",
				Phase:           phase,
				Attempt:         attempt,
				StartedAt:       startedUnix,
				InterruptedAt:   time.Now().Unix(),
				InterruptReason: intReason,
			})
			fmt.Printf("[schedule] 检测到进程停止或升级信号，已显式记录中断 slot=%s phase=%s，保留既有清单兜底\n", slotKey, phase)
			return
		}
		if err != nil && pubGenOut == 0 {
			officialScheduler.lastError = err.Error()
			officialScheduler.mu.Unlock()
			saveScheduleRunState(schedulerStatePath(), scheduleRunState{
				SlotKey:   slotKey,
				SlotUnix:  slotUnix,
				Status:    "failed",
				Phase:     phase,
				Attempt:   attempt,
				StartedAt: startedUnix,
				LastError: err.Error(),
			})
			fmt.Printf("[schedule] %s失败: %v\n", reason, err)
			return
		}
		officialScheduler.lastSuccess = time.Now()
		if err != nil {
			officialScheduler.lastError = "清单已发布，附带导出警告: " + err.Error()
		} else {
			officialScheduler.lastError = ""
		}
		officialScheduler.mu.Unlock()
		if pubGenOut == 0 {
			pubGenOut, _ = readPublishedManifestMeta(baseDir)
		}
		lastErrStr := ""
		if err != nil {
			lastErrStr = err.Error()
		}
		saveScheduleRunState(schedulerStatePath(), scheduleRunState{
			SlotKey:             slotKey,
			SlotUnix:            slotUnix,
			Status:              "published",
			Phase:               "complete",
			Attempt:             attempt,
			StartedAt:           startedUnix,
			LastError:           lastErrStr,
			PublishedGeneration: pubGenOut,
		})
		fmt.Printf("[schedule] %s完成 slot=%s gen=%d\n", reason, slotKey, pubGenOut)
	})
	return nil
}

func runScheduledOfficial(ctx context.Context, cfg scheduleConfig) error {
	token := scheduledGitHubToken(cfg)
	if token == "" {
		return errors.New("定时任务未配置 GitHub Token")
	}
	parts := strings.Split(cfg.GitHubRepo, "/")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return errors.New("定时任务 GitHub 仓库格式应为 owner/repo")
	}
	outFile := "scheduled-results." + cfg.Format
	cliCfg := &cliConfig{
		enabled: true, configResolved: true, mode: "official", scanMode: cfg.ScanMode,
		ipType: cfg.IPType, threads: cfg.Threads, port: cfg.Port, delay: cfg.Delay,
		dc: cfg.TargetDC, outFile: outFile, speedLimit: cfg.SpeedLimit, speedMin: cfg.SpeedMin,
		speedURL: cfg.SpeedURL, lossMax: cfg.LossMax, officialQualified: true,
		showProgress: false, noColor: true, taskCtx: ctx,
		export: cliExportConfig{
			Format: cfg.Format, Fields: "compact", GitHub: true, GitHubSet: true,
			GHRepo: cfg.GitHubRepo, GHBranch: cfg.GitHubBranch, GHPath: cfg.GitHubPath,
			GHMessage: cfg.GitHubMessage, GHToken: token,
		},
	}
	return runOfficialCLI(cliCfg)
}

func runScheduledTask(cfg scheduleConfig) error {
	_, err := runScheduledTaskWithContext(context.Background(), cfg, "")
	return err
}

func runScheduledTaskWithContext(ctx context.Context, cfg scheduleConfig, slotKey string) (int64, error) {
	if cfg.Mode == "nsb" {
		return runScheduledNSBWithContext(ctx, cfg, slotKey)
	}
	return 0, runScheduledOfficial(ctx, cfg)
}

func runScheduledNSB(cfg scheduleConfig) error {
	_, err := runScheduledNSBWithContext(context.Background(), cfg, "")
	return err
}

func runScheduledNSBWithContext(ctx context.Context, cfg scheduleConfig, slotKey string) (int64, error) {
	token := scheduledGitHubToken(cfg)
	if token == "" {
		return 0, errors.New("定时任务未配置 GitHub Token")
	}
	parts := strings.Split(cfg.GitHubRepo, "/")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return 0, errors.New("定时任务 GitHub 仓库格式应为 owner/repo")
	}
	outFile := "scheduled-nsb-results." + cfg.Format
	scheduledWorkers := cfg.SpeedTest
	if _, proxyEnabled, _ := loadProxySpeedConfig(); proxyEnabled && scheduledWorkers > 1 {
		scheduledWorkers = 1
	}
	cliCfg := &cliConfig{
		enabled: true, configResolved: true, mode: "nsb", scanMode: cfg.ScanMode,
		threads: cfg.Threads, delay: cfg.Delay, resultLimit: cfg.ResultLimit,
		sourceURL: strings.Join(cfg.SourceURLs, "\n"), outFile: outFile,
		nsbFallbackPort: cfg.FallbackPort, speedTest: scheduledWorkers, speedURL: cfg.SpeedURL,
		lossMax: cfg.LossMax, enableTLS: cfg.EnableTLS, compactNSB: cfg.Compact,
		nsbIPType: "all", nsbQualified: true, nsbDC: cfg.TargetDC,
		nsbSpeedMin: cfg.SpeedMin, nsbSpeedLimit: cfg.SpeedLimit,
		wsProbe:      cfg.WSProbe,
		showProgress: false, noColor: true,
		taskCtx:      ctx,
		scheduleSlot: slotKey,
		export: cliExportConfig{
			Format: cfg.Format, Fields: "compact", GitHub: true, GitHubSet: true,
			GHRepo: cfg.GitHubRepo, GHBranch: cfg.GitHubBranch, GHPath: cfg.GitHubPath,
			GHMessage: cfg.GitHubMessage, GHToken: token,
		},
	}
	err := runNSBCLI(cliCfg)
	heartbeatMeasurementLedger(time.Now())
	return cliCfg.publishedGen, err
}
