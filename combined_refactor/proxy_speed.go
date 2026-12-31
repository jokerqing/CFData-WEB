package main

// Optional deployment configuration enables production-equivalent downloads.
// Credentials stay in a private file and are passed to Xray on stdin only.
import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const googleProxySpeedURL = "https://dl.google.com/linux/direct/google-chrome-stable_current_amd64.deb"
const sustainedURL = "https://dl.google.com/android/repository/android-ndk-r27c-linux.zip"
const proxySpeedBytes int64 = 50_000_000
const proxySpeedRounds = 3
const proxySpeedMinimumMbps = 20.0
const maxProxyL3WallBudget = 16 * time.Minute
const leaseProtocolVersion = 2

var errDuplicateScheduleSlot = errors.New("duplicate schedule slot already published")
var selfBinarySHAOnce sync.Once
var cachedSelfBinarySHA string

func selfBinarySHA256() string {
	selfBinarySHAOnce.Do(func() {
		exe, err := os.Executable()
		if err != nil || strings.TrimSpace(exe) == "" {
			return
		}
		f, err := os.Open(exe)
		if err != nil {
			return
		}
		defer f.Close()
		h := sha256.New()
		if _, err := io.Copy(h, f); err == nil {
			cachedSelfBinarySHA = hex.EncodeToString(h.Sum(nil))
		}
	})
	return cachedSelfBinarySHA
}

func writeProtocolInfo(w io.Writer) error {
	return json.NewEncoder(w).Encode(map[string]any{
		"appVersion":    appVersion,
		"leaseProtocol": leaseProtocolVersion,
		"binarySha256":  selfBinarySHA256(),
		"capabilities": []string{
			"safe-interrupt",
			"slot-dedup",
			"fault-preempt-40ms",
			"atomic-tags",
			"monotonic-generation",
		},
	})
}

type proxySpeedConfig struct {
	Enabled bool   `json:"enabled"`
	URI     string `json:"uri"`
}
type proxySpeedRound struct {
	ttfb      float64
	midpoint  float64
	dlStart   float64
	firstByte float64
	dlEnd     float64
	failure   string
	Status    int     `json:"status"`
	Bytes     int64   `json:"bytes"`
	Seconds   float64 `json:"seconds"`
	Mbps      float64 `json:"mbps"`
}
type proxySpeedProof struct {
	Endpoint              string            `json:"endpoint"`
	StartedAt             int64             `json:"startedAt,omitempty"`
	CheckedAt             int64             `json:"checkedAt"`
	MinimumMbps           float64           `json:"minimumMbps"`
	Rows                  []proxySpeedRound `json:"rows"`
	WSAverageMilliseconds float64           `json:"wsAverageMilliseconds,omitempty"`
	WSAttempts            int               `json:"wsAttempts,omitempty"`
	DC                    string            `json:"dc,omitempty"`
	Country               string            `json:"country,omitempty"`
}

type proxyFunnelStats struct {
	InputParsed     int  `json:"inputParsed"`
	L1Passed        int  `json:"l1Passed"`
	L1Truncated     int  `json:"l1Truncated"`
	WSProbed        int  `json:"wsProbed"`
	WSPassed        int  `json:"wsPassed"`
	WSRejected      int  `json:"wsRejected"`
	DistinctIPs     int  `json:"distinctIPs"`
	AltPortsMerged  int  `json:"altPortsMerged"`
	L3Tested        int  `json:"l3Tested"`
	L3Qualified     int  `json:"l3Qualified"`
	L3Failed        int  `json:"l3Failed"`
	L3BudgetStopped bool `json:"l3BudgetStopped,omitempty"`
}

var proxySpeedProofs sync.Map
var latestProxyFunnel atomic.Value

func proxySpeedDir() string { p, _ := os.Executable(); return filepath.Dir(p) }
func loadProxySpeedConfig() (proxySpeedConfig, bool, error) {
	var cfg proxySpeedConfig
	data, err := os.ReadFile(filepath.Join(proxySpeedDir(), "cfdata-proxy-speed.json"))
	if errors.Is(err, os.ErrNotExist) {
		return cfg, false, nil
	}
	if err != nil {
		return cfg, true, errors.New("真实代理测速配置无法读取")
	}
	if json.Unmarshal(data, &cfg) != nil {
		return cfg, true, errors.New("真实代理测速配置无效")
	}
	if !cfg.Enabled {
		return cfg, false, nil
	}
	u, err := url.Parse(cfg.URI)
	if err != nil || u.Scheme != "vless" || u.User == nil {
		return cfg, true, errors.New("真实代理测速参数无效")
	}
	q := u.Query()
	if q.Get("type") != "ws" || q.Get("security") != "tls" || q.Get("sni") == "" || q.Get("host") == "" || q.Get("path") == "" {
		return cfg, true, errors.New("真实代理测速传输配置无效")
	}
	return cfg, true, nil
}

func proxySpeedXrayConfig(cfg proxySpeedConfig, ip string, port, listenPort int) ([]byte, error) {
	u, err := url.Parse(cfg.URI)
	if err != nil {
		return nil, errors.New("代理参数无效")
	}
	q := u.Query()
	settings := map[string]any{
		"log":      map[string]any{"loglevel": "none"},
		"inbounds": []any{map[string]any{"listen": "127.0.0.1", "port": listenPort, "protocol": "http", "settings": map[string]any{}}},
		"outbounds": []any{map[string]any{"protocol": "vless", "settings": map[string]any{"vnext": []any{map[string]any{"address": ip, "port": port, "users": []any{map[string]any{"id": u.User.Username(), "encryption": "none"}}}}},
			"streamSettings": map[string]any{"network": "ws", "security": "tls", "tlsSettings": map[string]any{"serverName": q.Get("sni"), "fingerprint": firstNonEmpty(q.Get("fp"), "chrome"), "alpn": strings.Split(firstNonEmpty(q.Get("alpn"), "http/1.1"), ",")}, "wsSettings": map[string]any{"path": q.Get("path"), "headers": map[string]any{"Host": q.Get("host")}}}}},
	}
	return json.Marshal(settings)
}

func downloadProxySpeedRound(ctx context.Context, client *http.Client, target string, minimumMbps ...float64) (proxySpeedRound, error) {
	return downloadProxyRange(ctx, client, target, proxySpeedBytes, minimumMbps...)
}

func downloadProxyRange(ctx context.Context, client *http.Client, target string, size int64, minimumMbps ...float64) (proxySpeedRound, error) {
	row := proxySpeedRound{}
	req, err := http.NewRequestWithContext(ctx, "GET", target, nil)
	if err != nil {
		return row, errors.New("测速地址无效")
	}
	req.Header.Set("Range", fmt.Sprintf("bytes=0-%d", size-1))
	req.Header.Set("Accept-Encoding", "identity")
	start := time.Now()
	row.dlStart = float64(start.UnixMilli()) / 1000.0
	if len(minimumMbps) > 0 && minimumMbps[0] > 0 {
		// With a fixed byte count, a round cannot recover to the minimum speed
		// after this elapsed time, even if the remaining bytes arrive instantly.
		budget := time.Duration(float64(size) * 8 / 1e6 / minimumMbps[0] * float64(time.Second))
		roundCtx, cancel := context.WithDeadline(ctx, start.Add(budget))
		defer cancel()
		req = req.WithContext(roundCtx)
	}
	var first atomic.Int64
	var firstUnixMilli atomic.Int64
	// Record >= 1ns strictly when GotFirstResponseByte fires so sub-tick loopback
	// responses never report 0s TTFB while failed connections still remain 0.
	trace := &httptrace.ClientTrace{GotFirstResponseByte: func() {
		if first.CompareAndSwap(0, max(int64(1), time.Since(start).Nanoseconds())) {
			firstUnixMilli.Store(time.Now().UnixMilli())
		}
	}}
	response, err := client.Do(req.WithContext(httptrace.WithClientTrace(req.Context(), trace)))
	row.Seconds = time.Since(start).Seconds()
	row.ttfb = float64(first.Load()) / 1e9
	if fbMs := firstUnixMilli.Load(); fbMs > 0 {
		row.firstByte = float64(fbMs) / 1000.0
	}
	if err != nil {
		row.dlEnd = max(row.dlStart, float64(time.Now().UnixMilli())/1000.0)
		return row, fmt.Errorf("真实代理下载连接失败或超时: %v", err)
	}
	defer response.Body.Close()
	row.Status = response.StatusCode
	if response.StatusCode != http.StatusPartialContent || !strings.HasPrefix(response.Header.Get("Content-Range"), fmt.Sprintf("bytes 0-%d/", size-1)) {
		row.dlEnd = max(row.dlStart, float64(time.Now().UnixMilli())/1000.0)
		return row, errors.New("测速文件没有返回完整指定范围")
	}
	if size == 100_000_000 || size == 200_000_000 {
		// One response, one clock. Never join ranges or time a second connection.
		encoding := response.Header.Get("Content-Encoding")
		total, parseErr := strconv.ParseInt(strings.TrimPrefix(response.Header.Get("Content-Range"),
			fmt.Sprintf("bytes 0-%d/", size-1)), 10, 64)
		if parseErr != nil || total < 200_000_000 || (encoding != "" && !strings.EqualFold(encoding, "identity")) ||
			(response.ContentLength >= 0 && response.ContentLength != size) {
			row.dlEnd = max(row.dlStart, float64(time.Now().UnixMilli())/1000.0)
			return row, errors.New("invalid sustained range")
		}
		row.Bytes, err = io.CopyN(io.Discard, response.Body, size/2)
		row.midpoint = time.Since(start).Seconds()
		if err == nil {
			var tail int64
			tail, err = io.Copy(io.Discard, io.LimitReader(response.Body, size/2+1))
			row.Bytes += tail
		}
	} else {
		row.Bytes, err = io.Copy(io.Discard, io.LimitReader(response.Body, size+1))
	}
	row.Seconds = time.Since(start).Seconds()
	row.dlEnd = max(row.dlStart, float64(time.Now().UnixMilli())/1000.0)
	if err != nil || row.Bytes != size {
		return row, errors.New("测速文件下载不完整")
	}
	row.Mbps = float64(row.Bytes) * 8 / 1e6 / row.Seconds
	return row, nil
}

func runProxySpeedTest(ctx context.Context, ip string, port int, target string) (float64, string, bool) {
	return runProxySpeedTestWithMinimum(ctx, ip, port, target, proxySpeedMinimumMbps)
}

func runProxySpeedTestWithMinimum(ctx context.Context, ip string, port int, target string, minimumMbps float64) (float64, string, bool) {
	return runProxyDownloads(ctx, ip, port, target, minimumMbps, nil, 0)
}

// A short check is independent of the scheduled three-round publication.
func runProxyDownloads(ctx context.Context, ip string, port int, target string, minimumMbps float64, short *proxySpeedRound, size int64) (float64, string, bool) {
	taskStartMs := time.Now().UnixMilli()
	lctx := getProxyLedgerContext(ctx)
	epStr := net.JoinHostPort(ip, strconv.Itoa(port))
	reqBytes := proxySpeedBytes
	if short != nil && size > 0 {
		reqBytes = size
	}
	recordSetupAbort := func(reason string) {
		if lctx == nil {
			return
		}
		isPre := lctx.Preempted != nil && lctx.Preempted.Load()
		st := "setup_failed"
		if isPre {
			st = "preempted"
			reason = "preempted_by_fault_priority"
		}
		appendProxyDownloadLedger(proxyLedgerWriteArgs{
			Category:       lctx.Category,
			RoundIndex:     1,
			TaskStartTs:    float64(taskStartMs) / 1000.0,
			TaskEndTs:      max(float64(taskStartMs)/1000.0, float64(time.Now().UnixMilli())/1000.0),
			RequestedBytes: reqBytes,
			ReceivedBytes:  0,
			HTTPStatus:     0,
			ExitCode:       1,
			Status:         st,
			FailureReason:  reason,
			Preempted:      isPre,
			Endpoint:       epStr,
			Generation:     lctx.Generation,
			ScheduleSlot:   lctx.ScheduleSlot,
		})
	}
	minimumMbps = max(proxySpeedMinimumMbps, minimumMbps)
	cfg, enabled, err := loadProxySpeedConfig()
	if !enabled {
		return 0, "", false
	}
	if err != nil {
		recordSetupAbort("proxy_config_error")
		return 0, err.Error(), true
	}
	target = firstNonEmpty(target, googleProxySpeedURL)
	if !strings.Contains(target, "://") {
		target = "https://" + target
	}
	parsed, err := url.Parse(target)
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() != "dl.google.com" || parsed.Path != "/linux/direct/google-chrome-stable_current_amd64.deb" {
		recordSetupAbort("invalid_speed_url")
		return 0, "真实代理测速需要使用配置的 Google 文件地址", true
	}
	if short != nil && (size == 100_000_000 || size == 200_000_000) {
		// Same TLS host. The regular object is too small for a 200 MB range.
		target = sustainedURL
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		recordSetupAbort("port_alloc_failed")
		return 0, "无法分配测速端口", true
	}
	listenPort := listener.Addr().(*net.TCPAddr).Port
	listener.Close()
	config, err := proxySpeedXrayConfig(cfg, ip, port, listenPort)
	if err != nil {
		recordSetupAbort("xray_config_failed")
		return 0, "代理配置生成失败", true
	}
	childCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	command := exec.CommandContext(childCtx, filepath.Join(proxySpeedDir(), "proxy-speed", "xray"), "run", "-c", "stdin:")
	command.Stdin = bytes.NewReader(config)
	command.Env = append(os.Environ(), "SSL_CERT_FILE="+filepath.Join(proxySpeedDir(), "proxy-speed", "ca-certificates.crt"))
	command.Stdout = io.Discard
	command.Stderr = io.Discard
	if command.Start() != nil {
		recordSetupAbort("xray_start_failed")
		return 0, "真实代理测速组件无法启动", true
	}
	defer func() { cancel(); _ = command.Wait() }()
	proxyURL, _ := url.Parse("http://127.0.0.1:" + strconv.Itoa(listenPort))
	ready := false
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		conn, e := net.DialTimeout("tcp", proxyURL.Host, 100*time.Millisecond)
		if e == nil {
			conn.Close()
			ready = true
			break
		}
		select {
		case <-ctx.Done():
			recordSetupAbort("canceled_during_xray_startup")
			return 0, "测速已取消", true
		case <-time.After(50 * time.Millisecond):
		}
	}
	if !ready {
		recordSetupAbort("xray_ready_timeout")
		return 0, "真实代理测速组件未就绪", true
	}
	transport := &http.Transport{Proxy: http.ProxyURL(proxyURL), TLSClientConfig: tlsConfigWithRootCAs(parsed.Hostname()), DisableCompression: true, DisableKeepAlives: true, TLSHandshakeTimeout: 6 * time.Second}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 15 * time.Second, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}
	if short != nil {
		client.Timeout = probeTimeout(size)
		roundCtx, stop := context.WithTimeout(ctx, probeTimeout(size))
		defer stop()
		row, downloadErr := downloadProxyRange(roundCtx, client, target, size)
		if downloadErr != nil {
			switch {
			case errors.Is(roundCtx.Err(), context.DeadlineExceeded), os.IsTimeout(downloadErr), row.Seconds >= client.Timeout.Seconds():
				row.failure = "timeout"
			case row.Status == 0:
				row.failure = "connect"
			case row.Status != 206:
				row.failure = "http"
			default:
				row.failure = "range_or_body"
			}
		}
		if lctx != nil {
			isPre := lctx.Preempted != nil && lctx.Preempted.Load()
			st, reason := classifyProxyRoundStatus(row, size, 0, downloadErr, isPre)
			dlS := &row.dlStart
			dlE := &row.dlEnd
			var fb *float64
			if row.firstByte > 0 {
				v := row.firstByte
				fb = &v
			}
			appendProxyDownloadLedger(proxyLedgerWriteArgs{
				Category:        lctx.Category,
				RoundIndex:      1,
				TaskStartTs:     float64(taskStartMs) / 1000.0,
				TaskEndTs:       max(float64(taskStartMs)/1000.0, row.dlEnd),
				DownloadStartTs: dlS,
				FirstByteTs:     fb,
				DownloadEndTs:   dlE,
				RequestedBytes:  size,
				ReceivedBytes:   row.Bytes,
				HTTPStatus:      row.Status,
				ExitCode:        boolToExitCode(st != "ok"),
				Status:          st,
				FailureReason:   reason,
				Preempted:       isPre,
				Endpoint:        epStr,
				Generation:      lctx.Generation,
				ScheduleSlot:    lctx.ScheduleSlot,
			})
		}
		*short = row
		return 0, "", true
	}
	proof := proxySpeedProof{
		Endpoint:    epStr,
		StartedAt:   time.Now().Unix(),
		MinimumMbps: 1e9,
	}
	roundTaskStart := float64(taskStartMs) / 1000.0
	for i := 0; i < proxySpeedRounds; i++ {
		if i > 0 {
			roundTaskStart = float64(time.Now().UnixMilli()) / 1000.0
		}
		row, e := downloadProxySpeedRound(ctx, client, target, minimumMbps)
		if lctx != nil {
			isPre := lctx.Preempted != nil && lctx.Preempted.Load()
			st, reason := classifyProxyRoundStatus(row, proxySpeedBytes, minimumMbps, e, isPre)
			dlS := &row.dlStart
			dlE := &row.dlEnd
			var fb *float64
			if row.firstByte > 0 {
				v := row.firstByte
				fb = &v
			}
			appendProxyDownloadLedger(proxyLedgerWriteArgs{
				Category:        lctx.Category,
				RoundIndex:      i + 1,
				TaskStartTs:     min(roundTaskStart, row.dlStart),
				TaskEndTs:       max(roundTaskStart, row.dlEnd),
				DownloadStartTs: dlS,
				FirstByteTs:     fb,
				DownloadEndTs:   dlE,
				RequestedBytes:  proxySpeedBytes,
				ReceivedBytes:   row.Bytes,
				HTTPStatus:      row.Status,
				ExitCode:        boolToExitCode(st != "ok"),
				Status:          st,
				FailureReason:   reason,
				Preempted:       isPre,
				Endpoint:        epStr,
				Generation:      lctx.Generation,
				ScheduleSlot:    lctx.ScheduleSlot,
			})
		}
		if e != nil {
			return 0, e.Error(), true
		}
		if row.Mbps < minimumMbps {
			return 0, fmt.Sprintf("真实代理下载低于 %.2f Mbps", minimumMbps), true
		}
		proof.Rows = append(proof.Rows, row)
		proof.MinimumMbps = min(proof.MinimumMbps, row.Mbps)
	}
	proof.CheckedAt = max(proof.StartedAt, time.Now().Unix())
	proxySpeedProofs.Store(proof.Endpoint, proof)
	return proof.MinimumMbps * 1e6 / 8 / 1024 / 1024, "", true
}

func collectProxySpeedProofs(cfg *cliConfig, rows []cliResultRow, started time.Time) ([]proxySpeedProof, float64) {
	proofs := []proxySpeedProof{}
	requiredMbps := max(proxySpeedMinimumMbps, cfg.nsbSpeedMin*8*1024*1024/1e6)
	for _, row := range rows {
		endpoint := net.JoinHostPort(row["ip"], row["port"])
		value, ok := proxySpeedProofs.Load(endpoint)
		if !ok {
			continue
		}
		proof := value.(proxySpeedProof)
		if proof.CheckedAt < started.Unix() || len(proof.Rows) != proxySpeedRounds || proof.MinimumMbps < requiredMbps {
			continue
		}
		if cfg.wsProbe.Enabled {
			latency, err := strconv.ParseFloat(strings.TrimSuffix(row["wsLatency"], "ms"), 64)
			if err != nil || latency <= 0 || row["wsSuccessRate"] != fmt.Sprintf("%d/%d", cfg.wsProbe.Attempts, cfg.wsProbe.Attempts) || (cfg.wsProbe.MaxLatencyMS > 0 && latency > float64(cfg.wsProbe.MaxLatencyMS)) {
				continue
			}
			proof.WSAverageMilliseconds = latency
			proof.WSAttempts = cfg.wsProbe.Attempts
		}
		proof.DC = strings.ToUpper(strings.TrimSpace(row["dc"]))
		proof.Country = strings.ToUpper(strings.TrimSpace(firstNonEmpty(row["loc"], row["dcCountry"])))
		proofs = append(proofs, proof)
	}
	return proofs, requiredMbps
}

func shouldPublishProxySpeedManifest(cfg *cliConfig) (bool, error) {
	_, enabled, err := loadProxySpeedConfig()
	if !enabled {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !strings.HasPrefix(filepath.Base(cfg.outFile), "scheduled-nsb-results.") {
		return false, nil
	}
	return true, nil
}

// Only a completed scheduled run can replace this authoritative manifest.
// Intermediate scan files and old measurements cannot be consumed by HAProxy.
func publishProxySpeedManifest(cfg *cliConfig, rows []cliResultRow, started time.Time) error {
	ok, err := shouldPublishProxySpeedManifest(cfg)
	if err != nil || !ok {
		return err
	}
	return writeProxySpeedManifest(cfg, rows, started, filepath.Join(proxySpeedDir(), "cfdata-proxy-quality.json"))
}

// The search target stays independent of the minimum safe publication size.
func writeProxySpeedManifest(cfg *cliConfig, rows []cliResultRow, started time.Time, path string) error {
	proofs, requiredMbps := collectProxySpeedProofs(cfg, rows, started)
	const minimumNodes = 3
	if len(proofs) < minimumNodes {
		return fmt.Errorf("真实代理测速合格节点少于最低发布数量 %d 个，保留上次发布结果", minimumNodes)
	}
	sourceIP, err := detectMeasurementSourceIPv4()
	if err != nil {
		return err
	}
	return withExclusiveLockFile(filepath.Join(filepath.Dir(path), ".proxy-quality-publish.lock"), 15*time.Second, func() error {
		var prevGen int64
		var prevSlot string
		if prevRaw, readErr := os.ReadFile(path); readErr == nil {
			var prevDoc struct {
				GeneratedAt  int64  `json:"generatedAt"`
				ScheduleSlot string `json:"scheduleSlot"`
			}
			if json.Unmarshal(prevRaw, &prevDoc) == nil {
				prevGen = prevDoc.GeneratedAt
				prevSlot = strings.TrimSpace(prevDoc.ScheduleSlot)
			}
		}
		if slot := strings.TrimSpace(cfg.scheduleSlot); slot != "" && prevSlot == slot {
			cfg.publishedGen = prevGen
			return errDuplicateScheduleSlot
		}
		newGen := max(time.Now().Unix(), prevGen+1)
		doc := map[string]any{
			"schema":         3,
			"producer":       "CFData-WEB",
			"leaseProtocol":  leaseProtocolVersion,
			"sourceIP":       sourceIP,
			"generatedAt":    newGen,
			"speedURL":       cfg.speedURL,
			"thresholdMbps":  requiredMbps,
			"wsMaxLatencyMs": cfg.wsProbe.MaxLatencyMS,
			"bytesPerRound":  proxySpeedBytes,
			"rounds":         proxySpeedRounds,
			"nodes":          proofs,
		}
		if slot := strings.TrimSpace(cfg.scheduleSlot); slot != "" {
			doc["scheduleSlot"] = slot
		}
		if rawFunnel := latestProxyFunnel.Load(); rawFunnel != nil {
			if f, ok := rawFunnel.(proxyFunnelStats); ok && f.InputParsed > 0 {
				doc["funnel"] = f
			}
		}
		data, marshalErr := json.MarshalIndent(doc, "", "  ")
		if marshalErr != nil {
			return marshalErr
		}
		tmp, tmpErr := os.CreateTemp(filepath.Dir(path), ".proxy-quality-*")
		if tmpErr != nil {
			return tmpErr
		}
		defer os.Remove(tmp.Name())
		if _, tmpErr = tmp.Write(data); tmpErr == nil {
			tmpErr = tmp.Sync()
		}
		closeErr := tmp.Close()
		if tmpErr != nil {
			return tmpErr
		}
		if closeErr != nil {
			return closeErr
		}
		if renameErr := os.Rename(tmp.Name(), path); renameErr != nil {
			return renameErr
		}
		cfg.publishedGen = newGen
		return nil
	})
}

func detectMeasurementSourceIPv4() (string, error) {
	if raw := strings.TrimSpace(os.Getenv("CFDATA_SOURCE_IP")); raw != "" {
		ip := net.ParseIP(raw)
		if ip == nil || ip.To4() == nil {
			return "", errors.New("CFDATA_SOURCE_IP must be an IPv4 address")
		}
		return ip.To4().String(), nil
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return "", nil
	}
	for _, addr := range addrs {
		var ip net.IP
		switch v := addr.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if ip == nil || ip.IsLoopback() {
			continue
		}
		if ip4 := ip.To4(); ip4 != nil && !ip4.IsLinkLocalUnicast() {
			return ip4.String(), nil
		}
	}
	return "", nil
}

// Count distinct public IPv4 addresses, rather than multiple ports of one IP.
func uniqueProxySpeedCandidates(results []iptestResult) []iptestResult {
	selected, _ := groupProxySpeedCandidates(results)
	return selected
}

// Keep eligible alternate ports for each IP: a working WS handshake does not
// guarantee that a particular port can carry a complete proxy download.
func groupProxySpeedCandidates(results []iptestResult) ([]iptestResult, map[string][]iptestResult) {
	groups := map[string][]iptestResult{}
	seenEndpoints := map[string]bool{}
	selected := make([]iptestResult, 0, len(results))
	for _, result := range results {
		ip := net.ParseIP(result.ipAddr)
		if ip == nil || ip.To4() == nil || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() {
			continue
		}
		address := ip.String()
		endpoint := net.JoinHostPort(address, strconv.Itoa(result.port))
		if seenEndpoints[endpoint] {
			continue
		}
		seenEndpoints[endpoint] = true
		if len(groups[address]) == 0 {
			selected = append(selected, result)
		}
		groups[address] = append(groups[address], result)
	}
	return selected, groups
}

var cfOfficialIPv4Nets = func() []*net.IPNet {
	cidrs := []string{
		"173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
		"141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
		"197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
		"104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
	}
	out := make([]*net.IPNet, 0, len(cidrs))
	for _, c := range cidrs {
		if _, network, err := net.ParseCIDR(c); err == nil {
			out = append(out, network)
		}
	}
	return out
}()

func isCFOfficialIPv4(ipStr string) bool {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false
	}
	ip4 := ip.To4()
	if ip4 == nil {
		return false
	}
	for _, network := range cfOfficialIPv4Nets {
		if network.Contains(ip4) {
			return true
		}
	}
	return false
}

func ipv4Slash24(ipStr string) string {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return ipStr
	}
	if ip4 := ip.To4(); ip4 != nil {
		return fmt.Sprintf("%d.%d.%d.0/24", ip4[0], ip4[1], ip4[2])
	}
	return ipStr
}

// Preserve regional diversity (especially higher-L1-RTT HKG official & RP nodes)
// BEFORE applying the L1 resultLimit (2000) truncation so WS/L3 never starves HKG.
func capNSBScanResultsPreservingRegions(results []iptestResult, limit int) []iptestResult {
	sortNSBResults(results, 0)
	if limit <= 0 || len(results) <= limit {
		return results
	}
	apacOther := map[string]bool{"SIN": true, "TPE": true, "KHH": true, "MFM": true, "ICN": true}
	jpColos := map[string]bool{"NRT": true, "KIX": true, "FUK": true, "OKA": true}
	usColos := map[string]bool{"LAX": true, "SJC": true, "SEA": true, "SAN": true, "OAK": true, "PDX": true}

	type indexed struct {
		idx int
		res iptestResult
	}
	var hkgOff, hkgRP, apacPool, jpPool, usPool []indexed
	for i, r := range results {
		dc := strings.ToUpper(strings.TrimSpace(r.dataCenter))
		it := indexed{idx: i, res: r}
		switch {
		case dc == "HKG" && isCFOfficialIPv4(r.ipAddr):
			hkgOff = append(hkgOff, it)
		case dc == "HKG":
			hkgRP = append(hkgRP, it)
		case apacOther[dc]:
			apacPool = append(apacPool, it)
		case jpColos[dc]:
			jpPool = append(jpPool, it)
		case usColos[dc]:
			usPool = append(usPool, it)
		}
	}

	picked := make([]bool, len(results))
	kept := make([]iptestResult, 0, limit)
	take := func(items []indexed, quota int) {
		if quota <= 0 || len(kept) >= limit {
			return
		}
		usedNets := map[string]bool{}
		count := 0
		for _, distinct := range []bool{true, false} {
			for _, it := range items {
				if count >= quota || len(kept) >= limit {
					return
				}
				if picked[it.idx] {
					continue
				}
				net24 := ipv4Slash24(it.res.ipAddr)
				if distinct && usedNets[net24] {
					continue
				}
				picked[it.idx] = true
				usedNets[net24] = true
				kept = append(kept, it.res)
				count++
			}
		}
	}

	take(hkgOff, min(80, limit/8))
	take(hkgRP, min(80, limit/8))
	take(apacPool, min(60, limit/10))
	take(jpPool, min(120, limit/6))
	take(usPool, min(60, limit/10))

	for i, r := range results {
		if len(kept) >= limit {
			break
		}
		if !picked[i] {
			kept = append(kept, r)
		}
	}
	sortNSBResults(kept, 0)
	return kept
}

func proxyLeaseDir() string {
	if env := strings.TrimSpace(os.Getenv("CFDATA_LEASE_DIR")); env != "" {
		return env
	}
	return filepath.Join(proxySpeedDir(), ".cfdata-leases")
}

var forbiddenProdPrefixesInGoTests = []string{
	"/var/lib/cf-haproxy",
	"/opt/cfdata",
	"/var/lib/cfdata-retest",
	"/etc/haproxy",
	"/etc/cf-haproxy",
	"/run/lock/cf-haproxy",
	"/run/haproxy",
}

func assertNotProductionPathInTests(targetPath string) {
	if !testing.Testing() && os.Getenv("CFDATA_FORBID_PROD_PATHS") != "1" {
		return
	}
	checkOne := func(raw string) {
		norm := strings.TrimRight(filepath.ToSlash(raw), "/")
		if norm == "" {
			norm = "/"
		}
		for _, pref := range forbiddenProdPrefixesInGoTests {
			if pref == "/run/lock/cf-haproxy" {
				if norm == pref || strings.HasPrefix(norm, pref) {
					panic(fmt.Sprintf("FORBIDDEN production path write during Go test: %s (matched %s)", targetPath, pref))
				}
			} else if norm == pref || strings.HasPrefix(norm, pref+"/") {
				panic(fmt.Sprintf("FORBIDDEN production path write during Go test: %s (matched %s)", targetPath, pref))
			}
		}
	}
	checkOne(targetPath)
	if abs, err := filepath.Abs(targetPath); err == nil {
		checkOne(abs)
	}
}

func writeAtomicLeaseJSON(path string, payload any) {
	assertNotProductionPathInTests(path)
	dir := filepath.Dir(path)
	if os.MkdirAll(dir, 0755) != nil {
		return
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return
	}
	tmp, err := os.CreateTemp(dir, ".lease-*")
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
	_ = os.Chmod(name, 0644)
	_ = os.Rename(name, path)
}

func proxyLeaseActive(role string, now float64) bool {
	data, err := os.ReadFile(filepath.Join(proxyLeaseDir(), role+".json"))
	if err != nil {
		return false
	}
	var doc struct {
		StartedAt float64 `json:"startedAt"`
		ExpiresAt float64 `json:"expiresAt"`
	}
	if json.Unmarshal(data, &doc) != nil {
		return false
	}
	return doc.StartedAt <= now+2 && doc.ExpiresAt > now
}

func proxyFaultPriorityRequested(now float64) bool {
	data, err := os.ReadFile(filepath.Join(proxyLeaseDir(), "fault-priority.json"))
	if err != nil {
		return false
	}
	var doc struct {
		ExpiresAt float64 `json:"expiresAt"`
	}
	if json.Unmarshal(data, &doc) != nil {
		return false
	}
	return doc.ExpiresAt > now
}

var errExclusiveLockTimeout = errors.New("exclusive lock acquisition timed out")

func withExclusiveLockFileWithTimeout(lockPath string, maxWait time.Duration, fn func() error) error {
	assertNotProductionPathInTests(lockPath)
	unlock, err := acquireOSFileLock(lockPath, maxWait)
	if err != nil {
		return err
	}
	defer unlock()
	return fn()
}

func withExclusiveLockFile(lockPath string, _ time.Duration, fn func() error) error {
	return withExclusiveLockFileWithTimeout(lockPath, 2500*time.Millisecond, fn)
}

func proxyUpgradePending(now float64) bool {
	data, err := os.ReadFile(filepath.Join(proxyLeaseDir(), "upgrade-pending.json"))
	if err != nil {
		return false
	}
	var doc struct {
		ExpiresAt float64 `json:"expiresAt"`
	}
	if json.Unmarshal(data, &doc) != nil {
		return false
	}
	return doc.ExpiresAt > now
}

func requestProxyFaultPriority(ttl time.Duration) func() {
	now := float64(time.Now().UnixNano()) / 1e9
	token := fmt.Sprintf("%d-%.6f", os.Getpid(), now)
	path := filepath.Join(proxyLeaseDir(), "fault-priority.json")
	writeAtomicLeaseJSON(path, map[string]any{
		"role":        "fault-check",
		"protocol":    leaseProtocolVersion,
		"token":       token,
		"requestedAt": now,
		"expiresAt":   now + ttl.Seconds(),
	})
	return func() {
		raw, err := os.ReadFile(path)
		if err != nil {
			return
		}
		var cur struct {
			Token string `json:"token"`
		}
		if json.Unmarshal(raw, &cur) == nil && (cur.Token == "" || cur.Token == token) {
			_ = os.Remove(path)
		}
	}
}

func proxyIsBusyFor(role string) bool {
	now := float64(time.Now().UnixNano()) / 1e9
	if role != "fault-check" && proxyFaultPriorityRequested(now) {
		return true
	}
	if (role == "hk-watch" || role == "retest") && proxyUpgradePending(now) {
		return true
	}
	var conflicts []string
	switch role {
	case "hk-watch":
		conflicts = []string{"fault-check", "retest", "nsb-scan"}
	case "retest":
		conflicts = []string{"fault-check", "nsb-scan", "hk-watch"}
	case "nsb-scan":
		conflicts = []string{"fault-check"}
	}
	for _, other := range conflicts {
		if proxyLeaseActive(other, now) {
			return true
		}
	}
	return false
}

func acquireProxyLease(role string, ttl time.Duration) func() {
	now := float64(time.Now().UnixNano()) / 1e9
	token := fmt.Sprintf("%d-%.6f", os.Getpid(), now)
	dir := proxyLeaseDir()
	path := filepath.Join(dir, role+".json")
	payload := map[string]any{
		"role":         role,
		"protocol":     leaseProtocolVersion,
		"binarySha256": selfBinarySHA256(),
		"token":        token,
		"startedAt":    now,
		"expiresAt":    now + ttl.Seconds(),
	}
	wait := 2500 * time.Millisecond
	if role == "fault-check" || role == "fault-check-403" {
		wait = 200 * time.Millisecond
	}
	if err := withExclusiveLockFileWithTimeout(filepath.Join(dir, ".arbitrator.lock"), wait, func() error {
		writeAtomicLeaseJSON(path, payload)
		return nil
	}); err != nil && (role == "fault-check" || role == "fault-check-403") {
		// Fault protection never blocks on lock contention
		writeAtomicLeaseJSON(path, payload)
	}
	return func() {
		releaseFn := func() {
			data, err := os.ReadFile(path)
			if err != nil {
				return
			}
			var cur struct {
				Token string `json:"token"`
			}
			if json.Unmarshal(data, &cur) == nil && cur.Token == token {
				_ = os.Remove(path)
			}
		}
		if err := withExclusiveLockFileWithTimeout(filepath.Join(dir, ".arbitrator.lock"), 400*time.Millisecond, func() error {
			releaseFn()
			return nil
		}); err != nil {
			releaseFn()
		}
	}
}

// Cooperatively abort an in-flight background download within <=40ms when a production
// 403 fault check requests priority so fault-check never contends or blocks.
func withFaultPreemption(parent context.Context, preempted *atomic.Bool) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(parent)
	check := func() bool {
		now := float64(time.Now().UnixNano()) / 1e9
		if proxyFaultPriorityRequested(now) || proxyLeaseActive("fault-check", now) {
			if preempted != nil {
				preempted.Store(true)
			}
			cancel()
			return true
		}
		return false
	}
	if check() {
		return ctx, cancel
	}
	go func() {
		ticker := time.NewTicker(35 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if check() {
					return
				}
			}
		}
	}()
	return ctx, cancel
}

func waitForBackgroundLeasesToClear(maxWait time.Duration) {
	deadline := time.Now().Add(maxWait)
	sawBusy := false
	for time.Now().Before(deadline) {
		now := float64(time.Now().UnixNano()) / 1e9
		if !proxyLeaseActive("retest", now) && !proxyLeaseActive("hk-watch", now) && !proxyLeaseActive("nsb-scan", now) {
			if sawBusy {
				time.Sleep(60 * time.Millisecond)
			}
			return
		}
		sawBusy = true
		time.Sleep(25 * time.Millisecond)
	}
}

func yieldForFaultPriority(ctx context.Context, maxWait time.Duration) {
	deadline := time.Now().Add(maxWait)
	for time.Now().Before(deadline) {
		now := float64(time.Now().UnixNano()) / 1e9
		if !proxyFaultPriorityRequested(now) && !proxyLeaseActive("fault-check", now) {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(120 * time.Millisecond):
		}
	}
}

type proxyTransferWindow struct {
	Role   string  `json:"role"`
	Start  float64 `json:"start"`
	End    float64 `json:"end"`
	Seq    int     `json:"seq,omitempty"`
	Status string  `json:"status,omitempty"`
}

const (
	proxyWindowsRetentionSec = 86400.0
	proxyMaxWindows          = 2048
	proxyLedgerRetentionSec  = 72 * 3600.0
	proxyLedgerMaxRecords    = 25000
	proxyLedgerMaxBytes      = 8_000_000
	proxyLedgerTargetRecords = 22000
	proxyLedgerTargetBytes   = 7_000_000
)

type proxyLedgerCtxKey struct{}

type proxyLedgerContext struct {
	Category     string
	ScheduleSlot string
	Generation   int64
	Preempted    *atomic.Bool
}

func withProxyLedgerContext(ctx context.Context, meta proxyLedgerContext) context.Context {
	return context.WithValue(ctx, proxyLedgerCtxKey{}, &meta)
}

func getProxyLedgerContext(ctx context.Context) *proxyLedgerContext {
	if ctx == nil {
		return nil
	}
	v, _ := ctx.Value(proxyLedgerCtxKey{}).(*proxyLedgerContext)
	return v
}

func activeSchedulerSlotKey() string {
	officialScheduler.mu.Lock()
	defer officialScheduler.mu.Unlock()
	return strings.TrimSpace(officialScheduler.activeSlot)
}

func parseEnvInt64(name string) int64 {
	v, err := strconv.ParseInt(strings.TrimSpace(os.Getenv(name)), 10, 64)
	if err != nil || v < 0 {
		return 0
	}
	return v
}

func boolToExitCode(failed bool) int {
	if failed {
		return 1
	}
	return 0
}

func classifyProxyRoundStatus(row proxySpeedRound, reqBytes int64, minMbps float64, err error, preempted bool) (string, string) {
	if preempted {
		return "preempted", "preempted_by_fault_priority"
	}
	if err != nil {
		switch {
		case row.Status == 403:
			return "http_403", "http_403_response"
		case row.Status > 0 && row.Status != http.StatusPartialContent:
			return "http_error", fmt.Sprintf("http_%d", row.Status)
		case row.Bytes > 0 && row.Bytes < reqBytes:
			return "partial", fmt.Sprintf("incomplete_%d_of_%d", row.Bytes, reqBytes)
		case row.failure == "timeout" || strings.Contains(strings.ToLower(err.Error()), "deadline") || strings.Contains(strings.ToLower(err.Error()), "timeout"):
			return "timeout", "download_timeout"
		default:
			return "connect_failed", "connect_or_tls_failed"
		}
	}
	if minMbps > 0 && row.Mbps < minMbps {
		return "below_speed_floor", fmt.Sprintf("mbps_%.2f_below_%.2f", row.Mbps, minMbps)
	}
	return "ok", ""
}

func anonProxyEndpoint(ep string) string {
	ep = strings.TrimSpace(ep)
	if ep == "" {
		return "EP-none"
	}
	if strings.HasPrefix(ep, "EP-") {
		return ep
	}
	sum := sha256.Sum256([]byte("cfdata-ep-v1:" + ep))
	return "EP-" + hex.EncodeToString(sum[:])[:12]
}

func anonProxyGeneration(gen int64) string {
	if gen <= 0 {
		pubGen, _ := readPublishedManifestMeta(proxySpeedDir())
		gen = pubGen
	}
	if gen <= 0 {
		return "G-00000000"
	}
	sum := sha256.Sum256([]byte(fmt.Sprintf("cfdata-gen:%d", gen)))
	return "G-" + hex.EncodeToString(sum[:])[:8]
}

type proxyLedgerRecord struct {
	Schema          int      `json:"schema"`
	Seq             int      `json:"seq"`
	PrevHash        string   `json:"prevHash"`
	RecordHash      string   `json:"recordHash"`
	HostScope       string   `json:"hostScope"`
	Category        string   `json:"category"`
	RoundIndex      int      `json:"roundIndex"`
	TaskStartTs     float64  `json:"taskStartTs"`
	TaskEndTs       float64  `json:"taskEndTs"`
	DownloadStartTs *float64 `json:"downloadStartTs"`
	FirstByteTs     *float64 `json:"firstByteTs"`
	DownloadEndTs   *float64 `json:"downloadEndTs"`
	RequestedBytes  int64    `json:"requestedBytes"`
	ReceivedBytes   int64    `json:"receivedBytes"`
	HTTPStatus      int      `json:"httpStatus"`
	ExitCode        int      `json:"exitCode"`
	Status          string   `json:"status"`
	FailureReason   string   `json:"failureReason"`
	Preempted       bool     `json:"preempted"`
	AnonEndpoint    string   `json:"anonEndpoint"`
	SlotName        string   `json:"slotName"`
	AnonGen         string   `json:"anonGen"`
	ScheduleSlot    string   `json:"scheduleSlot"`
}

type proxyLedgerOutageInterval struct {
	StartTs float64 `json:"startTs"`
	EndTs   float64 `json:"endTs"`
	GapSec  float64 `json:"gapSec"`
	Reason  string  `json:"reason,omitempty"`
}

type proxyLedgerSourceInfo struct {
	RegisteredAt       float64                     `json:"registeredAt"`
	ContinuousSinceTs  float64                     `json:"continuousSinceTs"`
	LastHeartbeatTs    float64                     `json:"lastHeartbeatTs"`
	HeartbeatCount     int                         `json:"heartbeatCount"`
	MaxHeartbeatGapSec float64                     `json:"maxHeartbeatGapSec"`
	OutageIntervals    []proxyLedgerOutageInterval `json:"outageIntervals"`
	RecordsWritten     int                         `json:"recordsWritten"`
	EntrypointVerified bool                        `json:"entrypointVerified"`
	EntrypointSha256   string                      `json:"entrypointSha256,omitempty"`
	EntrypointName     string                      `json:"entrypointName,omitempty"`
	Healthy            bool                        `json:"healthy"`
}

type proxyLedgerMeta struct {
	Schema                     int                              `json:"schema"`
	Initialized                bool                             `json:"initialized"`
	HostScope                  string                           `json:"hostScope"`
	CollectorStartedAt         *float64                         `json:"collectorStartedAt"`
	ContinuousSinceTs          *float64                         `json:"continuousSinceTs"`
	LastHeartbeatTs            *float64                         `json:"lastHeartbeatTs"`
	WatermarkTs                *float64                         `json:"watermarkTs"`
	HeartbeatCount             int                              `json:"heartbeatCount"`
	MaxAllowedHeartbeatGapSec  float64                          `json:"maxAllowedHeartbeatGapSec"`
	MaxObservedHeartbeatGapSec float64                          `json:"maxObservedHeartbeatGapSec"`
	OutageIntervals            []proxyLedgerOutageInterval      `json:"outageIntervals"`
	CollectorHealthy           bool                             `json:"collectorHealthy"`
	AnomalyReasons             []string                         `json:"anomalyReasons"`
	Sources                    map[string]proxyLedgerSourceInfo `json:"sources"`
	RetentionSeconds           int                              `json:"retentionSeconds"`
	MaxRecords                 int                              `json:"maxRecords"`
	MaxBytes                   int                              `json:"maxBytes"`
	LastSeq                    int                              `json:"lastSeq"`
	LastHash                   string                           `json:"lastHash"`
	FirstRetainedSeq           int                              `json:"firstRetainedSeq"`
	AnchorPrevHash             string                           `json:"anchorPrevHash"`
	RetainedCount              int                              `json:"retainedCount"`
	FileBytes                  int                              `json:"fileBytes"`
	FirstRetainedTs            *float64                         `json:"firstRetainedTs"`
	LastRetainedTs             *float64                         `json:"lastRetainedTs"`
	EvictedByAgeCount          int                              `json:"evictedByAgeCount"`
	EvictedByAgeMaxSeq         int                              `json:"evictedByAgeMaxSeq"`
	EvictedByCapCount          int                              `json:"evictedByCapCount"`
	EvictedByCapMaxSeq         int                              `json:"evictedByCapMaxSeq"`
	CorruptDroppedCount        int                              `json:"corruptDroppedCount"`
	RecoveredMetaLagCount      int                              `json:"recoveredMetaLagCount"`
	TornTailRecoveredCount     int                              `json:"tornTailRecoveredCount"`
	DuplicateSeqConflictCount  int                              `json:"duplicateSeqConflictCount"`
}

func computeProxyLedgerRecordHash(rec proxyLedgerRecord) string {
	tsMs := int64(math.Round(rec.TaskStartTs * 1000.0))
	teMs := int64(math.Round(rec.TaskEndTs * 1000.0))
	canonical := fmt.Sprintf(
		"%d|%s|%s|%s|%d|%d|%d|%d|%d|%d|%d|%s|%s|%s",
		rec.Seq, rec.PrevHash, rec.HostScope, rec.Category, rec.RoundIndex,
		tsMs, teMs, rec.RequestedBytes, rec.ReceivedBytes,
		rec.HTTPStatus, rec.ExitCode, rec.Status, rec.AnonEndpoint, rec.AnonGen,
	)
	sum := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(sum[:])[:16]
}

func quantizeMs(v float64) float64 {
	return math.Round(v*1000.0) / 1000.0
}

type proxyLedgerWriteArgs struct {
	Category        string
	RoundIndex      int
	TaskStartTs     float64
	TaskEndTs       float64
	DownloadStartTs *float64
	FirstByteTs     *float64
	DownloadEndTs   *float64
	RequestedBytes  int64
	ReceivedBytes   int64
	HTTPStatus      int
	ExitCode        int
	Status          string
	FailureReason   string
	Preempted       bool
	Endpoint        string
	Generation      int64
	ScheduleSlot    string
}

const (
	defaultMaxLedgerHeartbeatGapSec = 300.0
	maxHostOutageIntervalsRetained  = 128
	maxSrcOutageIntervalsRetained   = 32
)

var measurementSourceEntrypoints = map[string]string{
	"nsb-scan":        "cfdata",
	"hk-watch":        "cfdata-hk-watch",
	"retest":          "cfdata-retest",
	"fault-check-403": "cfdata-challenge",
}

func defaultProxyLedgerMeta() proxyLedgerMeta {
	return proxyLedgerMeta{
		Schema:                    3,
		Initialized:               false,
		HostScope:                 "measurement",
		MaxAllowedHeartbeatGapSec: defaultMaxLedgerHeartbeatGapSec,
		OutageIntervals:           []proxyLedgerOutageInterval{},
		CollectorHealthy:          false,
		AnomalyReasons:            []string{},
		Sources:                   map[string]proxyLedgerSourceInfo{},
		RetentionSeconds:          int(proxyLedgerRetentionSec),
		MaxRecords:                proxyLedgerMaxRecords,
		MaxBytes:                  proxyLedgerMaxBytes,
		LastHash:                  "GENESIS",
		AnchorPrevHash:            "GENESIS",
	}
}

func addProxyLedgerAnomaly(meta *proxyLedgerMeta, reason string) {
	meta.CollectorHealthy = false
	for _, r := range meta.AnomalyReasons {
		if r == reason {
			return
		}
	}
	meta.AnomalyReasons = append(meta.AnomalyReasons, reason)
	if len(meta.AnomalyReasons) > 32 {
		meta.AnomalyReasons = meta.AnomalyReasons[len(meta.AnomalyReasons)-32:]
	}
}

func recordProxyHostHeartbeat(meta *proxyLedgerMeta, startTs, endTs float64) {
	maxGap := meta.MaxAllowedHeartbeatGapSec
	if maxGap <= 0 {
		maxGap = defaultMaxLedgerHeartbeatGapSec
		meta.MaxAllowedHeartbeatGapSec = maxGap
	}
	s := quantizeMs(startTs)
	e := quantizeMs(max(startTs, endTs))
	prevPtr := meta.LastHeartbeatTs
	if prevPtr == nil {
		prevPtr = meta.WatermarkTs
	}
	if prevPtr != nil {
		prevF := quantizeMs(*prevPtr)
		gap := quantizeMs(s - prevF)
		if gap > meta.MaxObservedHeartbeatGapSec {
			meta.MaxObservedHeartbeatGapSec = gap
		}
		if gap > maxGap {
			dup := false
			if n := len(meta.OutageIntervals); n > 0 {
				last := meta.OutageIntervals[n-1]
				dup = math.Abs(last.StartTs-prevF) <= 1e-3 && math.Abs(last.EndTs-s) <= 1e-3
			}
			if !dup {
				meta.OutageIntervals = append(meta.OutageIntervals, proxyLedgerOutageInterval{
					StartTs: prevF,
					EndTs:   s,
					GapSec:  gap,
					Reason:  "heartbeat_gap_exceeded",
				})
				if len(meta.OutageIntervals) > maxHostOutageIntervalsRetained {
					meta.OutageIntervals = meta.OutageIntervals[len(meta.OutageIntervals)-maxHostOutageIntervalsRetained:]
				}
			}
			cs := s
			meta.ContinuousSinceTs = &cs
		}
	} else {
		if meta.CollectorStartedAt == nil {
			cs := s
			meta.CollectorStartedAt = &cs
		}
		if meta.ContinuousSinceTs == nil {
			cs := s
			meta.ContinuousSinceTs = &cs
		}
	}
	newHB := e
	if prevPtr != nil && *prevPtr > newHB {
		newHB = quantizeMs(*prevPtr)
	}
	meta.LastHeartbeatTs = &newHB
	wm := newHB
	if meta.WatermarkTs != nil && *meta.WatermarkTs > wm {
		wm = quantizeMs(*meta.WatermarkTs)
	}
	meta.WatermarkTs = &wm
	meta.HeartbeatCount++
}

func fileSHA256Hex(path string) (string, error) {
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

func verifyMeasurementSourceEntrypoint(src, runtimeDir string) (bool, string, string) {
	epName := measurementSourceEntrypoints[src]
	if epName == "" {
		epName = src
	}
	if strings.TrimSpace(runtimeDir) == "" {
		sha := selfBinarySHA256()
		if len(sha) > 16 {
			sha = sha[:16]
		}
		return true, sha, epName
	}
	cand := filepath.Join(runtimeDir, epName)
	st, err := os.Stat(cand)
	if err != nil || st.IsDir() {
		return false, "", epName
	}
	digest, err := fileSHA256Hex(cand)
	if err != nil || digest == "" {
		return false, "", epName
	}
	cfdataPath := filepath.Join(runtimeDir, "cfdata")
	if cfSt, cfErr := os.Stat(cfdataPath); cfErr == nil && !cfSt.IsDir() {
		if cfDigest, dErr := fileSHA256Hex(cfdataPath); dErr != nil || cfDigest != digest {
			short := digest
			if len(short) > 16 {
				short = short[:16]
			}
			return false, short, epName
		}
	}
	short := digest
	if len(short) > 16 {
		short = short[:16]
	}
	return true, short, epName
}

func updateProxyLedgerSourceWithEntrypoint(
	meta *proxyLedgerMeta,
	src string,
	startTs, endTs float64,
	inc bool,
	epVerified bool,
	epSha, epName string,
) {
	if src == "" {
		return
	}
	if meta.Sources == nil {
		meta.Sources = map[string]proxyLedgerSourceInfo{}
	}
	maxGap := meta.MaxAllowedHeartbeatGapSec
	if maxGap <= 0 {
		maxGap = defaultMaxLedgerHeartbeatGapSec
	}
	s := quantizeMs(startTs)
	e := quantizeMs(max(startTs, endTs))
	if epName == "" {
		epName = measurementSourceEntrypoints[src]
		if epName == "" {
			epName = src
		}
	}
	cur, ok := meta.Sources[src]
	if !ok {
		cnt := 0
		if inc {
			cnt = 1
		}
		hb := 0.0
		hbCount := 0
		if epVerified {
			hb = e
			hbCount = 1
		}
		meta.Sources[src] = proxyLedgerSourceInfo{
			RegisteredAt:       s,
			ContinuousSinceTs:  s,
			LastHeartbeatTs:    hb,
			HeartbeatCount:     hbCount,
			MaxHeartbeatGapSec: 0,
			OutageIntervals:    []proxyLedgerOutageInterval{},
			RecordsWritten:     cnt,
			EntrypointVerified: epVerified,
			EntrypointSha256:   epSha,
			EntrypointName:     epName,
			Healthy:            epVerified,
		}
		return
	}
	if cur.OutageIntervals == nil {
		cur.OutageIntervals = []proxyLedgerOutageInterval{}
	}
	if s < cur.RegisteredAt || cur.RegisteredAt <= 0 {
		cur.RegisteredAt = s
	}
	if cur.ContinuousSinceTs <= 0 {
		cur.ContinuousSinceTs = cur.RegisteredAt
	}
	if epVerified {
		if cur.LastHeartbeatTs > 0 {
			prevF := quantizeMs(cur.LastHeartbeatTs)
			gap := quantizeMs(s - prevF)
			if gap > cur.MaxHeartbeatGapSec {
				cur.MaxHeartbeatGapSec = gap
			}
			if gap > maxGap {
				dup := false
				if n := len(cur.OutageIntervals); n > 0 {
					last := cur.OutageIntervals[n-1]
					dup = math.Abs(last.StartTs-prevF) <= 1e-3 && math.Abs(last.EndTs-s) <= 1e-3
				}
				if !dup {
					cur.OutageIntervals = append(cur.OutageIntervals, proxyLedgerOutageInterval{
						StartTs: prevF,
						EndTs:   s,
						GapSec:  gap,
					})
					if len(cur.OutageIntervals) > maxSrcOutageIntervalsRetained {
						cur.OutageIntervals = cur.OutageIntervals[len(cur.OutageIntervals)-maxSrcOutageIntervalsRetained:]
					}
				}
				cur.ContinuousSinceTs = s
			}
		}
		if e > cur.LastHeartbeatTs {
			cur.LastHeartbeatTs = e
		}
		cur.HeartbeatCount++
	}
	if inc {
		cur.RecordsWritten++
	}
	cur.EntrypointVerified = epVerified
	if epSha != "" {
		cur.EntrypointSha256 = epSha
	}
	if epName != "" {
		cur.EntrypointName = epName
	}
	cur.Healthy = epVerified
	meta.Sources[src] = cur
}

func updateProxyLedgerSource(meta *proxyLedgerMeta, src string, startTs, endTs float64, inc bool) {
	epSha := selfBinarySHA256()
	if len(epSha) > 16 {
		epSha = epSha[:16]
	}
	updateProxyLedgerSourceWithEntrypoint(meta, src, startTs, endTs, inc, true, epSha, "")
}

func floatPtrEqualMs(a, b *float64) bool {
	if (a == nil) != (b == nil) {
		return false
	}
	if a == nil {
		return true
	}
	return math.Abs(*a-*b) <= 1e-3
}

func proxyRecordsContentEqual(a, b proxyLedgerRecord) bool {
	return a.RecordHash == b.RecordHash &&
		a.Seq == b.Seq &&
		a.PrevHash == b.PrevHash &&
		a.HostScope == b.HostScope &&
		a.Category == b.Category &&
		a.RoundIndex == b.RoundIndex &&
		math.Abs(a.TaskStartTs-b.TaskStartTs) <= 1e-3 &&
		math.Abs(a.TaskEndTs-b.TaskEndTs) <= 1e-3 &&
		floatPtrEqualMs(a.DownloadStartTs, b.DownloadStartTs) &&
		floatPtrEqualMs(a.FirstByteTs, b.FirstByteTs) &&
		floatPtrEqualMs(a.DownloadEndTs, b.DownloadEndTs) &&
		a.RequestedBytes == b.RequestedBytes &&
		a.ReceivedBytes == b.ReceivedBytes &&
		a.HTTPStatus == b.HTTPStatus &&
		a.ExitCode == b.ExitCode &&
		a.Status == b.Status &&
		a.FailureReason == b.FailureReason &&
		a.Preempted == b.Preempted &&
		a.AnonEndpoint == b.AnonEndpoint &&
		a.SlotName == b.SlotName &&
		a.AnonGen == b.AnonGen &&
		a.ScheduleSlot == b.ScheduleSlot
}

func recordProxyLedgerAnomalySidecar(dir, reason, category string, nowTs float64) {
	ts := quantizeMs(nowTs)
	path := filepath.Join(dir, "download-ledger-anomaly.json")
	type sidecarDoc struct {
		Healthy        bool     `json:"healthy"`
		FirstAnomalyTs float64  `json:"firstAnomalyTs"`
		LastAnomalyTs  float64  `json:"lastAnomalyTs"`
		DropCount      int      `json:"dropCount"`
		Reasons        []string `json:"reasons"`
	}
	doc := sidecarDoc{Healthy: false, FirstAnomalyTs: ts, LastAnomalyTs: ts}
	if raw, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(raw, &doc)
		if doc.FirstAnomalyTs <= 0 {
			doc.FirstAnomalyTs = ts
		}
	}
	doc.Healthy = false
	doc.LastAnomalyTs = ts
	doc.DropCount++
	tag := reason
	if category != "" {
		tag = reason + ":" + category
	}
	found := false
	for _, r := range doc.Reasons {
		if r == tag {
			found = true
			break
		}
	}
	if !found {
		doc.Reasons = append(doc.Reasons, tag)
		if len(doc.Reasons) > 32 {
			doc.Reasons = doc.Reasons[len(doc.Reasons)-32:]
		}
	}
	writeAtomicLeaseJSON(path, doc)
}

func readProxyLedgerTailLine(path string, actualSize int64) (string, bool) {
	if actualSize <= 0 {
		return "", false
	}
	f, err := os.Open(path)
	if err != nil {
		return "", false
	}
	defer f.Close()
	const maxProbe int64 = 8192
	if actualSize > maxProbe {
		if _, err := f.Seek(actualSize-maxProbe, io.SeekStart); err != nil {
			return "", false
		}
	}
	chunk, err := io.ReadAll(f)
	if err != nil || len(chunk) == 0 || chunk[len(chunk)-1] != '\n' {
		return "", false
	}
	lines := strings.Split(string(chunk), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		s := strings.TrimSpace(lines[i])
		if s != "" {
			return s, true
		}
	}
	return "", false
}

func reconcileProxyLedgerAndMetaLocked(dir, hostScope string, nowTs float64) proxyLedgerMeta {
	ledgerPath := filepath.Join(dir, "download-ledger.jsonl")
	metaPath := filepath.Join(dir, "download-ledger-meta.json")
	anomPath := filepath.Join(dir, "download-ledger-anomaly.json")

	meta := defaultProxyLedgerMeta()
	meta.HostScope = hostScope
	metaExists := false
	hadCorruptMeta := false

	if mRaw, err := os.ReadFile(metaPath); err == nil {
		metaExists = true
		var rawMap map[string]any
		if json.Unmarshal(mRaw, &meta) != nil || json.Unmarshal(mRaw, &rawMap) != nil {
			hadCorruptMeta = true
			addProxyLedgerAnomaly(&meta, "corrupt_meta_json")
		} else {
			if _, hasInit := rawMap["initialized"]; !hasInit {
				meta.Initialized = true
			}
			if _, hasHealthy := rawMap["collectorHealthy"]; !hasHealthy {
				meta.CollectorHealthy = (meta.CorruptDroppedCount == 0 && len(meta.AnomalyReasons) == 0)
			}
		}
	}
	meta.Schema = 3
	meta.HostScope = hostScope
	if meta.MaxAllowedHeartbeatGapSec <= 0 {
		meta.MaxAllowedHeartbeatGapSec = defaultMaxLedgerHeartbeatGapSec
	}
	if meta.OutageIntervals == nil {
		meta.OutageIntervals = []proxyLedgerOutageInterval{}
	}
	if meta.LastHash == "" {
		meta.LastHash = "GENESIS"
	}
	if meta.AnchorPrevHash == "" {
		meta.AnchorPrevHash = "GENESIS"
	}
	if meta.AnomalyReasons == nil {
		meta.AnomalyReasons = []string{}
	}
	if meta.Sources == nil {
		meta.Sources = map[string]proxyLedgerSourceInfo{}
	}
	if _, err := os.Stat(anomPath); err == nil {
		addProxyLedgerAnomaly(&meta, "anomaly_sidecar_present")
	}

	st, statErr := os.Stat(ledgerPath)
	if statErr != nil {
		evFloor := max(meta.EvictedByAgeMaxSeq, meta.EvictedByCapMaxSeq)
		if metaExists && meta.LastSeq > evFloor {
			addProxyLedgerAnomaly(&meta, "ledger_file_deleted_with_nonzero_meta")
		}
		if f, cErr := os.OpenFile(ledgerPath, os.O_CREATE|os.O_WRONLY, 0644); cErr == nil {
			_ = f.Sync()
			_ = f.Close()
		}
		if !meta.Initialized && !hadCorruptMeta && len(meta.AnomalyReasons) == 0 {
			ts := quantizeMs(nowTs)
			meta.Initialized = true
			meta.CollectorHealthy = true
			meta.CollectorStartedAt = &ts
			meta.ContinuousSinceTs = &ts
			meta.LastHeartbeatTs = &ts
			meta.WatermarkTs = &ts
		}
		return meta
	}

	actualSize := st.Size()
	if actualSize == 0 {
		if metaExists && meta.LastSeq > 0 && meta.RetainedCount > 0 {
			addProxyLedgerAnomaly(&meta, "ledger_truncated_to_zero_behind_meta")
			meta.RetainedCount = 0
			meta.FileBytes = 0
		} else if !meta.Initialized && !hadCorruptMeta && len(meta.AnomalyReasons) == 0 {
			ts := quantizeMs(nowTs)
			meta.Initialized = true
			meta.CollectorHealthy = true
			meta.CollectorStartedAt = &ts
			meta.ContinuousSinceTs = &ts
			meta.LastHeartbeatTs = &ts
			meta.WatermarkTs = &ts
		}
		return meta
	}

	// Fast-path O(1) verification when byte count and persisted tail seq+hash match meta!
	if metaExists && !hadCorruptMeta && meta.Initialized && int64(meta.FileBytes) == actualSize && meta.LastSeq > 0 {
		if tailStr, ok := readProxyLedgerTailLine(ledgerPath, actualSize); ok {
			var tObj proxyLedgerRecord
			if json.Unmarshal([]byte(tailStr), &tObj) == nil &&
				tObj.Seq == meta.LastSeq &&
				tObj.RecordHash == meta.LastHash &&
				computeProxyLedgerRecordHash(tObj) == tObj.RecordHash {
				return meta
			}
		}
	}

	// Slow-path full reconciliation & crash-recovery scan
	rawBytes, rErr := os.ReadFile(ledgerPath)
	if rErr != nil {
		addProxyLedgerAnomaly(&meta, "ledger_read_failed")
		return meta
	}
	if len(rawBytes) > 0 && rawBytes[len(rawBytes)-1] != '\n' {
		lastNL := bytes.LastIndexByte(rawBytes, '\n')
		var prefix, frag []byte
		if lastNL >= 0 {
			prefix = rawBytes[:lastNL+1]
			frag = rawBytes[lastNL+1:]
		} else {
			frag = rawBytes
		}
		repaired := false
		var fObj proxyLedgerRecord
		if json.Unmarshal(bytes.TrimSpace(frag), &fObj) == nil && fObj.Seq > 0 && computeProxyLedgerRecordHash(fObj) == fObj.RecordHash {
			if cleanFrag, mErr := json.Marshal(fObj); mErr == nil {
				rawBytes = append(append([]byte{}, prefix...), append(cleanFrag, '\n')...)
				repaired = true
			}
		}
		if !repaired {
			rawBytes = prefix
			meta.TornTailRecoveredCount++
		}
		if wf, wErr := os.OpenFile(ledgerPath, os.O_WRONLY|os.O_TRUNC|os.O_CREATE, 0644); wErr == nil {
			_, _ = wf.Write(rawBytes)
			_ = wf.Sync()
			_ = wf.Close()
		}
		actualSize = int64(len(rawBytes))
	}

	bySeq := map[int]proxyLedgerRecord{}
	corruptFound := 0
	dupConflicts := 0
	exactDups := 0
	for _, ln := range strings.Split(string(rawBytes), "\n") {
		s := strings.TrimSpace(ln)
		if s == "" {
			continue
		}
		var rec proxyLedgerRecord
		if json.Unmarshal([]byte(s), &rec) != nil || rec.Seq <= 0 || computeProxyLedgerRecordHash(rec) != rec.RecordHash {
			corruptFound++
			continue
		}
		if prevSame, exists := bySeq[rec.Seq]; exists {
			if proxyRecordsContentEqual(prevSame, rec) {
				exactDups++
			} else {
				dupConflicts++
				addProxyLedgerAnomaly(&meta, fmt.Sprintf("duplicate_seq_conflict:%d", rec.Seq))
			}
			continue
		}
		bySeq[rec.Seq] = rec
	}

	if corruptFound > 0 {
		meta.CorruptDroppedCount += corruptFound
		addProxyLedgerAnomaly(&meta, fmt.Sprintf("corrupt_or_tampered_records:%d", corruptFound))
	}
	if dupConflicts > 0 {
		meta.DuplicateSeqConflictCount += dupConflicts
	}

	seqs := make([]int, 0, len(bySeq))
	for sq := range bySeq {
		seqs = append(seqs, sq)
	}
	sort.Ints(seqs)
	ordered := make([]proxyLedgerRecord, 0, len(seqs))
	for _, sq := range seqs {
		ordered = append(ordered, bySeq[sq])
	}

	chainBroken := false
	for i := 1; i < len(ordered); i++ {
		if ordered[i].Seq != ordered[i-1].Seq+1 || ordered[i].PrevHash != ordered[i-1].RecordHash {
			chainBroken = true
			break
		}
	}
	if len(ordered) > 0 && ordered[0].Seq == 1 && ordered[0].PrevHash != "GENESIS" {
		chainBroken = true
	}
	if chainBroken {
		addProxyLedgerAnomaly(&meta, "broken_seq_or_prev_hash_chain")
	}

	prevMetaSeq := meta.LastSeq
	prevMetaHash := meta.LastHash
	evFloor := max(meta.EvictedByAgeMaxSeq, meta.EvictedByCapMaxSeq)

	if len(ordered) == 0 {
		if prevMetaSeq > evFloor {
			addProxyLedgerAnomaly(&meta, "ledger_records_lost_below_meta_seq")
		}
		meta.RetainedCount = 0
		meta.FileBytes = int(actualSize)
		meta.FirstRetainedSeq = 0
		meta.FirstRetainedTs = nil
		meta.LastRetainedTs = nil
		return meta
	}

	tailRec := ordered[len(ordered)-1]
	tailSeq := tailRec.Seq
	tailHash := tailRec.RecordHash

	if !metaExists && !hadCorruptMeta {
		if corruptFound == 0 && dupConflicts == 0 && !chainBroken && ordered[0].Seq == 1 {
			meta.Initialized = true
			meta.CollectorHealthy = len(meta.AnomalyReasons) == 0
			fs := quantizeMs(ordered[0].TaskStartTs)
			wm := quantizeMs(max(tailRec.TaskEndTs, nowTs))
			meta.CollectorStartedAt = &fs
			meta.ContinuousSinceTs = &fs
			meta.WatermarkTs = &wm
			meta.RecoveredMetaLagCount++
		} else {
			meta.Initialized = true
			addProxyLedgerAnomaly(&meta, "unclean_initial_meta_rebuild")
		}
	} else if tailSeq > prevMetaSeq {
		anchorOK := false
		if prevMetaSeq == 0 && ordered[0].Seq == 1 && ordered[0].PrevHash == "GENESIS" {
			anchorOK = true
		} else if anchorRec, hasAnchor := bySeq[prevMetaSeq]; hasAnchor && anchorRec.RecordHash == prevMetaHash {
			anchorOK = true
		}
		if anchorOK && corruptFound == 0 && dupConflicts == 0 && !chainBroken {
			meta.RecoveredMetaLagCount++
			if len(meta.AnomalyReasons) == 0 && !hadCorruptMeta {
				meta.CollectorHealthy = true
			}
		} else {
			addProxyLedgerAnomaly(&meta, "tail_ahead_chain_mismatch_with_meta")
		}
	} else if tailSeq < prevMetaSeq {
		addProxyLedgerAnomaly(&meta, "ledger_behind_meta_seq")
	} else if tailHash != prevMetaHash {
		addProxyLedgerAnomaly(&meta, "tail_hash_mismatch_with_meta")
	}

	if exactDups > 0 && dupConflicts == 0 && corruptFound == 0 {
		if tmp, tErr := os.CreateTemp(dir, ".download-ledger-dedup-*"); tErr == nil {
			tName := tmp.Name()
			totalClean := 0
			wFailed := false
			for _, r := range ordered {
				b, mErr := json.Marshal(r)
				if mErr != nil {
					wFailed = true
					break
				}
				b = append(b, '\n')
				if _, wErr := tmp.Write(b); wErr != nil {
					wFailed = true
					break
				}
				totalClean += len(b)
			}
			if !wFailed && tmp.Sync() == nil && tmp.Close() == nil {
				_ = os.Chmod(tName, 0644)
				if os.Rename(tName, ledgerPath) == nil {
					actualSize = int64(totalClean)
				}
			} else {
				_ = tmp.Close()
				_ = os.Remove(tName)
			}
		}
	}

	if tailSeq >= prevMetaSeq {
		meta.LastSeq = tailSeq
		meta.LastHash = tailHash
	}
	meta.FirstRetainedSeq = ordered[0].Seq
	meta.AnchorPrevHash = ordered[0].PrevHash
	meta.RetainedCount = len(ordered)
	fs := quantizeMs(ordered[0].TaskStartTs)
	le := quantizeMs(tailRec.TaskEndTs)
	meta.FirstRetainedTs = &fs
	meta.LastRetainedTs = &le
	meta.FileBytes = int(actualSize)
	for _, r := range ordered {
		if !metaExists || r.Seq > prevMetaSeq {
			recordProxyHostHeartbeat(&meta, r.TaskStartTs, r.TaskEndTs)
			updateProxyLedgerSource(&meta, r.Category, r.TaskStartTs, r.TaskEndTs, r.Seq > prevMetaSeq)
		}
	}
	wm := le
	if meta.WatermarkTs != nil && *meta.WatermarkTs > wm {
		wm = *meta.WatermarkTs
	}
	wm = quantizeMs(wm)
	meta.WatermarkTs = &wm
	if meta.LastHeartbeatTs == nil {
		meta.LastHeartbeatTs = &wm
	}
	if meta.CollectorStartedAt == nil {
		meta.CollectorStartedAt = &fs
	}
	if meta.ContinuousSinceTs == nil {
		meta.ContinuousSinceTs = &fs
	}
	meta.Initialized = true
	return meta
}

func touchProxyLedgerWatermark(sources []string, nowTs float64, lockWait time.Duration) error {
	return touchProxyLedgerWatermarkInRuntime(sources, "", nowTs, lockWait)
}

func touchProxyLedgerWatermarkInRuntime(sources []string, runtimeDir string, nowTs float64, lockWait time.Duration) error {
	dir := proxyLeaseDir()
	assertNotProductionPathInTests(dir)
	_ = os.MkdirAll(dir, 0755)
	ts := quantizeMs(nowTs)
	if len(sources) == 0 {
		sources = []string{"nsb-scan", "hk-watch", "retest", "fault-check-403"}
	}
	return withExclusiveLockFileWithTimeout(filepath.Join(dir, ".arbitrator.lock"), lockWait, func() error {
		metaPath := filepath.Join(dir, "download-ledger-meta.json")
		meta := reconcileProxyLedgerAndMetaLocked(dir, "measurement", ts)
		if meta.CollectorStartedAt == nil || (meta.LastSeq == 0 && ts < *meta.CollectorStartedAt) {
			meta.CollectorStartedAt = &ts
			meta.ContinuousSinceTs = &ts
		}
		recordProxyHostHeartbeat(&meta, ts, ts)
		allEntrypointsOK := true
		for _, src := range sources {
			epOK, epSha, epName := verifyMeasurementSourceEntrypoint(src, runtimeDir)
			if !epOK {
				allEntrypointsOK = false
			}
			updateProxyLedgerSourceWithEntrypoint(&meta, src, ts, ts, false, epOK, epSha, epName)
		}
		meta.Initialized = true
		if allEntrypointsOK && len(meta.AnomalyReasons) == 0 && meta.CorruptDroppedCount == 0 && meta.DuplicateSeqConflictCount == 0 {
			meta.CollectorHealthy = true
		}
		writeAtomicLeaseJSON(metaPath, meta)
		return nil
	})
}

func heartbeatMeasurementLedger(now time.Time) {
	nowTs := float64(now.UnixMilli()) / 1000.0
	rtDir := proxySpeedDir()
	if testing.Testing() && strings.TrimSpace(os.Getenv("CFDATA_LEASE_DIR")) == "" {
		return
	}
	if _, err := os.Stat(filepath.Join(rtDir, "cfdata")); err == nil {
		_ = touchProxyLedgerWatermarkInRuntime(
			[]string{"nsb-scan", "hk-watch", "retest", "fault-check-403"},
			rtDir,
			nowTs,
			500*time.Millisecond,
		)
		return
	}
	_ = touchProxyLedgerWatermark([]string{"nsb-scan"}, nowTs, 500*time.Millisecond)
}

func compactProxyDownloadLedgerLocked(dir string, meta proxyLedgerMeta, nowTs float64) proxyLedgerMeta {
	ledgerPath := filepath.Join(dir, "download-ledger.jsonl")
	raw, err := os.ReadFile(ledgerPath)
	if err != nil {
		return meta
	}
	cutoff := nowTs - proxyLedgerRetentionSec
	type keptItem struct {
		rec  proxyLedgerRecord
		line []byte
	}
	var kept []keptItem
	for _, ln := range strings.Split(string(raw), "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" {
			continue
		}
		var r proxyLedgerRecord
		if json.Unmarshal([]byte(ln), &r) != nil || r.Seq <= 0 || computeProxyLedgerRecordHash(r) != r.RecordHash {
			meta.CorruptDroppedCount++
			addProxyLedgerAnomaly(&meta, "corrupt_dropped_during_compact")
			continue
		}
		endRef := r.TaskEndTs
		if r.DownloadEndTs != nil && *r.DownloadEndTs > 0 {
			endRef = *r.DownloadEndTs
		}
		if endRef > 0 && endRef < cutoff {
			meta.EvictedByAgeCount++
			if r.Seq > meta.EvictedByAgeMaxSeq {
				meta.EvictedByAgeMaxSeq = r.Seq
			}
			continue
		}
		b, err := json.Marshal(r)
		if err != nil {
			continue
		}
		kept = append(kept, keptItem{rec: r, line: append(b, '\n')})
	}
	totalBytes := 0
	for _, k := range kept {
		totalBytes += len(k.line)
	}
	if len(kept) > proxyLedgerMaxRecords || totalBytes > proxyLedgerMaxBytes {
		for len(kept) > 0 && (len(kept) > proxyLedgerTargetRecords || totalBytes > proxyLedgerTargetBytes) {
			dropped := kept[0]
			kept = kept[1:]
			totalBytes -= len(dropped.line)
			meta.EvictedByCapCount++
			if dropped.rec.Seq > meta.EvictedByCapMaxSeq {
				meta.EvictedByCapMaxSeq = dropped.rec.Seq
			}
		}
	}
	tmp, err := os.CreateTemp(dir, ".download-ledger-*")
	if err == nil {
		name := tmp.Name()
		writeErr := error(nil)
		for _, k := range kept {
			if _, wErr := tmp.Write(k.line); wErr != nil {
				writeErr = wErr
				break
			}
		}
		if writeErr == nil {
			writeErr = tmp.Sync()
		}
		closeErr := tmp.Close()
		if writeErr == nil && closeErr == nil {
			_ = os.Chmod(name, 0644)
			_ = os.Rename(name, ledgerPath)
		} else {
			_ = os.Remove(name)
		}
	}
	meta.RetainedCount = len(kept)
	meta.FileBytes = totalBytes
	if len(kept) > 0 {
		meta.FirstRetainedSeq = kept[0].rec.Seq
		meta.AnchorPrevHash = kept[0].rec.PrevHash
		fs := kept[0].rec.TaskStartTs
		le := kept[len(kept)-1].rec.TaskEndTs
		meta.FirstRetainedTs = &fs
		meta.LastRetainedTs = &le
	} else {
		meta.FirstRetainedSeq = 0
		meta.AnchorPrevHash = meta.LastHash
		meta.FirstRetainedTs = nil
		meta.LastRetainedTs = nil
	}
	return meta
}

func appendProxyDownloadLedger(args proxyLedgerWriteArgs) {
	_ = appendProxyDownloadLedgerWithWait(args, 2500*time.Millisecond)
}

func appendProxyDownloadLedgerWithWait(args proxyLedgerWriteArgs, lockWait time.Duration) error {
	dir := proxyLeaseDir()
	assertNotProductionPathInTests(dir)
	_ = os.MkdirAll(dir, 0755)
	tStart := quantizeMs(args.TaskStartTs)
	tEnd := quantizeMs(max(args.TaskStartTs, args.TaskEndTs))
	var dStart, dEnd, fbTs *float64
	if args.DownloadStartTs != nil && *args.DownloadStartTs > 0 {
		v := quantizeMs(*args.DownloadStartTs)
		dStart = &v
	}
	if args.DownloadEndTs != nil && *args.DownloadEndTs > 0 {
		base := 0.0
		if dStart != nil {
			base = *dStart
		}
		v := quantizeMs(max(base, *args.DownloadEndTs))
		dEnd = &v
	}
	if args.FirstByteTs != nil && *args.FirstByteTs > 0 {
		v := quantizeMs(*args.FirstByteTs)
		fbTs = &v
	}
	slotKey := strings.TrimSpace(args.ScheduleSlot)
	if slotKey == "" {
		slotKey = activeSchedulerSlotKey()
	}
	roundIdx := max(1, args.RoundIndex)

	err := withExclusiveLockFileWithTimeout(filepath.Join(dir, ".arbitrator.lock"), lockWait, func() error {
		ledgerPath := filepath.Join(dir, "download-ledger.jsonl")
		metaPath := filepath.Join(dir, "download-ledger-meta.json")
		meta := reconcileProxyLedgerAndMetaLocked(dir, "measurement", tEnd)
		seq := meta.LastSeq + 1
		prevHash := meta.LastHash
		rec := proxyLedgerRecord{
			Schema:          1,
			Seq:             seq,
			PrevHash:        prevHash,
			HostScope:       "measurement",
			Category:        args.Category,
			RoundIndex:      roundIdx,
			TaskStartTs:     tStart,
			TaskEndTs:       tEnd,
			DownloadStartTs: dStart,
			FirstByteTs:     fbTs,
			DownloadEndTs:   dEnd,
			RequestedBytes:  args.RequestedBytes,
			ReceivedBytes:   args.ReceivedBytes,
			HTTPStatus:      args.HTTPStatus,
			ExitCode:        args.ExitCode,
			Status:          args.Status,
			FailureReason:   args.FailureReason,
			Preempted:       args.Preempted,
			AnonEndpoint:    anonProxyEndpoint(args.Endpoint),
			SlotName:        "",
			AnonGen:         anonProxyGeneration(args.Generation),
			ScheduleSlot:    slotKey,
		}
		rec.RecordHash = computeProxyLedgerRecordHash(rec)
		encoded, err := json.Marshal(rec)
		if err != nil {
			return err
		}
		encoded = append(encoded, '\n')
		f, err := os.OpenFile(ledgerPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
		if err != nil {
			return err
		}
		_, wErr := f.Write(encoded)
		sErr := f.Sync()
		cErr := f.Close()
		if wErr != nil || sErr != nil || cErr != nil {
			return errors.New("ledger write failed")
		}
		st, _ := os.Stat(ledgerPath)
		curBytes := 0
		if st != nil {
			curBytes = int(st.Size())
		}
		meta.Initialized = true
		if meta.CollectorStartedAt == nil || (seq == 1 && tStart < *meta.CollectorStartedAt) {
			meta.CollectorStartedAt = &tStart
		}
		if meta.ContinuousSinceTs == nil || (seq == 1 && tStart < *meta.ContinuousSinceTs) {
			meta.ContinuousSinceTs = &tStart
		}
		recordProxyHostHeartbeat(&meta, tStart, tEnd)
		updateProxyLedgerSource(&meta, args.Category, tStart, tEnd, true)

		meta.LastSeq = seq
		meta.LastHash = rec.RecordHash
		if meta.FirstRetainedSeq == 0 {
			meta.FirstRetainedSeq = seq
			meta.AnchorPrevHash = prevHash
			fs := tStart
			meta.FirstRetainedTs = &fs
		}
		meta.RetainedCount++
		le := tEnd
		meta.LastRetainedTs = &le
		meta.FileBytes = curBytes

		if meta.RetainedCount > proxyLedgerMaxRecords || curBytes > proxyLedgerMaxBytes ||
			(meta.FirstRetainedTs != nil && tEnd-*meta.FirstRetainedTs > proxyLedgerRetentionSec+600) {
			meta = compactProxyDownloadLedgerLocked(dir, meta, tEnd)
		}
		writeAtomicLeaseJSON(metaPath, meta)

		if !args.Preempted && dStart != nil && dEnd != nil {
			wPath := filepath.Join(dir, "recent-windows.json")
			var doc struct {
				Windows []proxyTransferWindow `json:"windows"`
			}
			if raw, rErr := os.ReadFile(wPath); rErr == nil {
				_ = json.Unmarshal(raw, &doc)
			}
			cutoff := *dEnd - proxyWindowsRetentionSec
			kept := make([]proxyTransferWindow, 0, len(doc.Windows)+1)
			for _, w := range doc.Windows {
				if w.End >= cutoff {
					kept = append(kept, w)
				}
			}
			winRole := args.Category
			if winRole == "fault-check-403" {
				winRole = "fault-check"
			}
			kept = append(kept, proxyTransferWindow{
				Role: winRole, Start: *dStart, End: *dEnd, Seq: seq, Status: args.Status,
			})
			if len(kept) > proxyMaxWindows {
				kept = kept[len(kept)-proxyMaxWindows:]
			}
			writeAtomicLeaseJSON(wPath, map[string]any{"protocol": leaseProtocolVersion, "windows": kept})
		}
		return nil
	})
	if err != nil {
		reason := "ledger_io_error"
		if errors.Is(err, errExclusiveLockTimeout) {
			reason = "ledger_lock_timeout"
		}
		recordProxyLedgerAnomalySidecar(dir, reason, args.Category, tEnd)
	}
	return err
}

func recordProxyTransferWindow(role string, start, end time.Time) {
	s := float64(start.UnixNano()) / 1e9
	e := float64(end.UnixNano()) / 1e9
	if e < s {
		e = s
	}
	dir := proxyLeaseDir()
	path := filepath.Join(dir, "recent-windows.json")
	_ = withExclusiveLockFile(filepath.Join(dir, ".arbitrator.lock"), 5*time.Second, func() error {
		var doc struct {
			Windows []proxyTransferWindow `json:"windows"`
		}
		if raw, err := os.ReadFile(path); err == nil {
			_ = json.Unmarshal(raw, &doc)
		}
		cutoff := e - proxyWindowsRetentionSec
		kept := make([]proxyTransferWindow, 0, len(doc.Windows)+1)
		for _, w := range doc.Windows {
			if w.End >= cutoff {
				kept = append(kept, w)
			}
		}
		kept = append(kept, proxyTransferWindow{Role: role, Start: s, End: e})
		if len(kept) > proxyMaxWindows {
			kept = kept[len(kept)-proxyMaxWindows:]
		}
		writeAtomicLeaseJSON(path, map[string]any{"protocol": leaseProtocolVersion, "windows": kept})
		return nil
	})
}

func proxyWindowOverlapped(role string, start, end time.Time) bool {
	raw, err := os.ReadFile(filepath.Join(proxyLeaseDir(), "recent-windows.json"))
	if err != nil {
		return false
	}
	var doc struct {
		Windows []proxyTransferWindow `json:"windows"`
	}
	if json.Unmarshal(raw, &doc) != nil {
		return false
	}
	s := float64(start.UnixNano()) / 1e9
	e := float64(end.UnixNano()) / 1e9
	conflicts := map[string]bool{}
	switch role {
	case "hk-watch":
		conflicts["fault-check"], conflicts["retest"], conflicts["nsb-scan"] = true, true, true
	case "retest":
		conflicts["fault-check"], conflicts["nsb-scan"], conflicts["hk-watch"] = true, true, true
	default:
		conflicts["fault-check"] = true
	}
	for _, w := range doc.Windows {
		if conflicts[w.Role] && w.Start <= e && w.End >= s && min(w.End, e)-max(w.Start, s) >= 0 {
			return true
		}
	}
	return false
}

// Prevent L1 edge-latency early stop from starving high-throughput HKG/APAC candidates.
// Preserves all candidates; only moves a diverse /24 front-queue ahead of bulk scan order.
func prioritizeProxySpeedCandidates(results []iptestResult) []iptestResult {
	if len(results) <= 1 {
		return results
	}
	hasColo := false
	for i := range results {
		if strings.TrimSpace(results[i].dataCenter) != "" {
			hasColo = true
			break
		}
	}
	if !hasColo {
		return results
	}

	const primaryWSCeiling = 1050 * time.Millisecond
	apacOther := map[string]bool{"SIN": true, "TPE": true, "KHH": true, "MFM": true, "ICN": true}
	jpColos := map[string]bool{"NRT": true, "KIX": true, "FUK": true, "OKA": true}
	usWestColos := map[string]bool{"LAX": true, "SJC": true, "SEA": true, "SAN": true, "OAK": true, "PDX": true}

	type indexed struct {
		idx int
		res iptestResult
	}
	var hkgRP, hkgOff, apacAlt, jpPool, usPool []indexed
	for i, r := range results {
		dc := strings.ToUpper(strings.TrimSpace(r.dataCenter))
		item := indexed{idx: i, res: r}
		switch {
		case dc == "HKG" && !isCFOfficialIPv4(r.ipAddr):
			hkgRP = append(hkgRP, item)
		case dc == "HKG":
			hkgOff = append(hkgOff, item)
		case apacOther[dc]:
			apacAlt = append(apacAlt, item)
		case jpColos[dc]:
			jpPool = append(jpPool, item)
		case usWestColos[dc]:
			usPool = append(usPool, item)
		}
	}

	sortBucket := func(items []indexed) {
		sort.SliceStable(items, func(i, j int) bool {
			ai, aj := items[i].res, items[j].res
			if ai.lossRate != aj.lossRate {
				return ai.lossRate < aj.lossRate
			}
			wi, wj := ai.wsDuration, aj.wsDuration
			if wi > 0 && wj > 0 {
				overI := wi > primaryWSCeiling
				overJ := wj > primaryWSCeiling
				if overI != overJ {
					return !overI
				}
				if wi != wj {
					return wi < wj
				}
			}
			return ai.tcpDuration < aj.tcpDuration
		})
	}
	for _, b := range [][]indexed{hkgRP, hkgOff, apacAlt, jpPool, usPool} {
		sortBucket(b)
	}

	pickedIdx := make([]bool, len(results))
	usedNets := map[string]bool{}
	front := make([]iptestResult, 0, len(results))

	takeDistinct := func(items []indexed, quota int) {
		count := 0
		for _, it := range items {
			if count >= quota {
				break
			}
			if pickedIdx[it.idx] {
				continue
			}
			subnet := ipv4Slash24(it.res.ipAddr)
			if usedNets[subnet] {
				continue
			}
			pickedIdx[it.idx] = true
			usedNets[subnet] = true
			front = append(front, it.res)
			count++
		}
	}

	takeDistinct(hkgRP, 5)
	takeDistinct(hkgOff, 7)
	takeDistinct(apacAlt, 3)
	takeDistinct(jpPool, 5)
	takeDistinct(usPool, 2)

	for i, r := range results {
		if !pickedIdx[i] {
			front = append(front, r)
		}
	}
	return front
}

// The caller reports only the selected successful endpoint for each IP.
func runProxySpeedAlternatives(ctx context.Context, candidates []iptestResult, minimumMiBps float64, work func(iptestResult) (float64, string)) (iptestResult, float64, string) {
	var chosen iptestResult
	var speed float64
	var speedErr string
	for _, candidate := range candidates {
		if ctx.Err() != nil {
			return chosen, 0, "测速已取消"
		}
		chosen = candidate
		speed, speedErr = work(candidate)
		if speedErr == "" && speed/1024 >= minimumMiBps {
			return chosen, speed, ""
		}
	}
	return chosen, speed, speedErr
}

// Only accept a single public endpoint on stdin. The exporter checks membership.
func runChallengeProbe(input io.Reader, output io.Writer) bool {
	return runRangeProbe(input, output, 10_000_000)
}

// The 50 MB trial has a 20 Mbps deadline. Small checks retain their original budgets.
func probeTimeout(size int64) time.Duration {
	switch size {
	case 200_000_000:
		return 40 * time.Second
	case 100_000_000:
		return 25 * time.Second
	case proxySpeedBytes:
		return 20 * time.Second
	}
	return time.Duration(size) * 8 * time.Second / 10_000_000
}

func runRangeProbe(input io.Reader, output io.Writer, size int64) bool {
	return runProbe(input, output, size, false)
}

func runProbe(input io.Reader, output io.Writer, size int64, trial bool) bool {
	if size != 10_000_000 && !(trial && (size == proxySpeedBytes || size == 100_000_000 || size == 200_000_000)) && !(!trial && size == 20_000_000) {
		return false
	}
	raw, err := io.ReadAll(io.LimitReader(input, 65))
	if err != nil || len(raw) > 64 {
		return false
	}
	host, service, err := net.SplitHostPort(strings.TrimSpace(string(raw)))
	ip := net.ParseIP(host)
	port, portErr := strconv.Atoi(service)
	if err != nil || portErr != nil || port < 1 || port > 65535 || ip.To4() == nil || !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	var row proxySpeedRound
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second+probeTimeout(size))
	defer cancel()
	probeRole := strings.TrimSpace(os.Getenv("CFDATA_PROBE_ROLE"))
	genEnv := parseEnvInt64("CFDATA_GENERATION")
	if !trial {
		hbSrc := "fault-check-403"
		if probeRole == "retest" {
			hbSrc = "retest"
		} else if probeRole != "" {
			hbSrc = probeRole
		}
		if !testing.Testing() || strings.TrimSpace(os.Getenv("CFDATA_LEASE_DIR")) != "" {
			_ = touchProxyLedgerWatermark([]string{hbSrc}, float64(time.Now().UnixMilli())/1000.0, 250*time.Millisecond)
			defer func() {
				_ = touchProxyLedgerWatermark([]string{hbSrc}, float64(time.Now().UnixMilli())/1000.0, 250*time.Millisecond)
			}()
		}
	}
	if !trial && probeRole == "retest" {
		var preempted atomic.Bool
		pCtx, stopPreempt := withFaultPreemption(ctx, &preempted)
		pCtx = withProxyLedgerContext(pCtx, proxyLedgerContext{
			Category:   "retest",
			Generation: genEnv,
			Preempted:  &preempted,
		})
		_, failure, enabled := runProxyDownloads(pCtx, ip.String(), port, googleProxySpeedURL, 0, &row, size)
		stopPreempt()
		if preempted.Load() {
			return json.NewEncoder(output).Encode(struct {
				proxySpeedRound
				TTFB      float64 `json:"ttfb,omitempty"`
				DLStartTs float64 `json:"dlStartTs,omitempty"`
				DLEndTs   float64 `json:"dlEndTs,omitempty"`
				Preempted bool    `json:"preempted"`
			}{row, row.ttfb, row.dlStart, row.dlEnd, true}) == nil
		}
		if !enabled || failure != "" {
			return false
		}
	} else if !trial && size == 10_000_000 && os.Getenv("CFDATA_PARENT_LEASE") != "1" {
		clearPrio := requestProxyFaultPriority(18 * time.Second)
		defer clearPrio()
		waitForBackgroundLeasesToClear(700 * time.Millisecond)
		release := acquireProxyLease("fault-check", 16*time.Second)
		fcCtx := withProxyLedgerContext(ctx, proxyLedgerContext{
			Category:   "fault-check-403",
			Generation: genEnv,
		})
		_, failure, enabled := runProxyDownloads(fcCtx, ip.String(), port, googleProxySpeedURL, 0, &row, size)
		release()
		if !enabled || failure != "" {
			return false
		}
	} else {
		cat := probeRole
		if cat == "" {
			if trial {
				cat = "trial-probe"
			} else {
				cat = "fault-check-403"
			}
		}
		subCtx := withProxyLedgerContext(ctx, proxyLedgerContext{
			Category:   cat,
			Generation: genEnv,
		})
		_, failure, enabled := runProxyDownloads(subCtx, ip.String(), port, googleProxySpeedURL, 0, &row, size)
		if !enabled || failure != "" {
			return false
		}
	}
	if trial {
		return json.NewEncoder(output).Encode(struct {
			proxySpeedRound
			TTFB      float64 `json:"ttfb"`
			Midpoint  float64 `json:"midpoint,omitempty"`
			DLStartTs float64 `json:"dlStartTs,omitempty"`
			DLEndTs   float64 `json:"dlEndTs,omitempty"`
			Failure   string  `json:"failure"`
		}{row, row.ttfb, row.midpoint, row.dlStart, row.dlEnd, row.failure}) == nil
	}
	dlStartOut, dlEndOut := row.dlStart, row.dlEnd
	if row.failure != "" {
		row = proxySpeedRound{}
	}
	return json.NewEncoder(output).Encode(struct {
		proxySpeedRound
		TTFB      float64 `json:"ttfb,omitempty"`
		DLStartTs float64 `json:"dlStartTs,omitempty"`
		DLEndTs   float64 `json:"dlEndTs,omitempty"`
	}{row, row.ttfb, dlStartOut, dlEndOut}) == nil
}
