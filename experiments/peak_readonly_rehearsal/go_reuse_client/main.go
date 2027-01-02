package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

type traceSummary struct {
	GetConnHostPort    string  `json:"getConnHostPort"`
	GetConnTs          float64 `json:"getConnTs,omitempty"`
	GotConnTs          float64 `json:"gotConnTs,omitempty"`
	GotConnFired       bool    `json:"gotConnFired"`
	Reused             bool    `json:"reused"`
	WasIdle            bool    `json:"wasIdle"`
	IdleTimeMs         float64 `json:"idleTimeMs"`
	ConnID             string  `json:"connId"`
	DialSeq            int64   `json:"dialSeq"`
	LocalAddr          string  `json:"localAddr"`
	RemoteAddr         string  `json:"remoteAddr"`
	ProxyConfigured    bool    `json:"proxyConfigured"`
	ProxyAddr          string  `json:"proxyAddr,omitempty"`
	CACertConfigured   bool    `json:"caCertConfigured"`
	TLSServerName      string  `json:"tlsServerName,omitempty"`
	ConnectCount       int     `json:"connectCount"`
	ConnectStartTs     float64 `json:"connectStartTs,omitempty"`
	ConnectDoneTs      float64 `json:"connectDoneTs,omitempty"`
	ConnectMs          float64 `json:"connectMs,omitempty"`
	ConnectErr         string  `json:"connectErr,omitempty"`
	TLSHandshakeCount  int     `json:"tlsHandshakeCount"`
	TLSStartTs         float64 `json:"tlsStartTs,omitempty"`
	TLSDoneTs          float64 `json:"tlsDoneTs,omitempty"`
	TLSHandshakeMs     float64 `json:"tlsHandshakeMs,omitempty"`
	TLSVersion         string  `json:"tlsVersion,omitempty"`
	TLSALPN            string  `json:"tlsAlpn,omitempty"`
	TLSPeerSubject     string  `json:"tlsPeerSubject,omitempty"`
	TLSErr             string  `json:"tlsErr,omitempty"`
	WroteRequestCount  int     `json:"wroteRequestCount"`
	RetriedInTransport bool    `json:"retriedInTransport"`
	WroteRequestErr    string  `json:"wroteRequestErr,omitempty"`
	FirstByteTs        float64 `json:"firstByteTs,omitempty"`
	PutIdleConnFired   bool    `json:"putIdleConnFired"`
	PutIdleConnErr     string  `json:"putIdleConnErr,omitempty"`
}

type phaseResult struct {
	Phase             string       `json:"phase"`
	Arm               string       `json:"arm"`
	WorkerKind        string       `json:"workerKind"`
	GoVersion         string       `json:"goVersion"`
	GoPID             int          `json:"goPid"`
	TaskStartTs       float64      `json:"taskStartTs"`
	TaskEndTs         float64      `json:"taskEndTs"`
	DownloadStartTs   *float64     `json:"downloadStartTs"`
	FirstByteTs       *float64     `json:"firstByteTs"`
	LastPacketTs      *float64     `json:"lastPacketTs"`
	DownloadEndTs     *float64     `json:"downloadEndTs"`
	RequestedBytes    int64        `json:"requestedBytes"`
	ReceivedBytes     int64        `json:"receivedBytes"`
	HTTPStatus        int          `json:"httpStatus"`
	HTTPProto         string       `json:"httpProto"`
	ContentRange      string       `json:"contentRange"`
	ContentEncoding   string       `json:"contentEncoding"`
	Status            string       `json:"status"`
	FailureReason     string       `json:"failureReason"`
	AbortedExternally bool         `json:"abortedExternally"`
	TTFBMs            float64      `json:"ttfbMs"`
	TTFBSec           float64      `json:"ttfbSec"`
	FullSec           float64      `json:"fullSec"`
	BodySec           float64      `json:"bodySec"`
	FullMbps          float64      `json:"fullMbps"`
	BodyMbps          float64      `json:"bodyMbps"`
	Trace             traceSummary `json:"trace"`
}

type trialOutput struct {
	Event                string      `json:"event"`
	WorkerKind           string      `json:"workerKind"`
	GoVersion            string      `json:"goVersion"`
	Arm                  string      `json:"arm"`
	BlockIndex           int         `json:"blockIndex"`
	SlotInBlock          int         `json:"slotInBlock"`
	GoPID                int         `json:"goPid"`
	TransportPath        string      `json:"transportPath"`
	ExpectedHTTPProto    string      `json:"expectedHttpProto"`
	PinnedEndpoint       string      `json:"pinnedEndpoint"`
	Generation           string      `json:"generation"`
	GapConfiguredMs      int         `json:"gapConfiguredMs"`
	GapActualMs          float64     `json:"gapActualMs"`
	IdleClosedBeforeForm bool        `json:"idleClosedBeforeFormal"`
	Warmup               phaseResult `json:"warmup"`
	Formal               phaseResult `json:"formal"`
	ReuseExpectationMet  bool        `json:"reuseExpectationMet"`
	ReuseMismatchReason  string      `json:"reuseMismatchReason"`
}

type dialRegistry struct {
	mu      sync.Mutex
	pid     int
	counter atomic.Int64
	byPair  map[string]dialMeta
}

type dialMeta struct {
	seq    int64
	connID string
}

func newDialRegistry(pid int) *dialRegistry {
	return &dialRegistry{
		pid:    pid,
		byPair: make(map[string]dialMeta),
	}
}

func (r *dialRegistry) wrapDialer(d *net.Dialer) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := d.DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		seq := r.counter.Add(1)
		la := c.LocalAddr().String()
		ra := c.RemoteAddr().String()
		cid := fmt.Sprintf("pid%d-dial#%d:%s->%s", r.pid, seq, la, ra)
		r.mu.Lock()
		r.byPair[la+"|"+ra] = dialMeta{seq: seq, connID: cid}
		r.mu.Unlock()
		return c, nil
	}
}

func (r *dialRegistry) lookup(la, ra string) dialMeta {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.byPair[la+"|"+ra]
}

func nowSec() float64 {
	return float64(time.Now().UnixMicro()) / 1e6
}

func isLoopbackHost(rawURL string) bool {
	if strings.TrimSpace(rawURL) == "" {
		return true
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	h := u.Hostname()
	return h == "127.0.0.1" || h == "::1" || strings.EqualFold(h, "localhost")
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS1.3"
	case tls.VersionTLS12:
		return "TLS1.2"
	case tls.VersionTLS11:
		return "TLS1.1"
	case tls.VersionTLS10:
		return "TLS1.0"
	default:
		return ""
	}
}

func validate206RangeHeaders(resp *http.Response, expectedBytes int64, expectedProto string) (bool, string) {
	if expectedProto != "" && !strings.EqualFold(resp.Proto, expectedProto) {
		return false, fmt.Sprintf("protocol_mismatch:got_%s_want_%s", resp.Proto, expectedProto)
	}
	if resp.StatusCode == http.StatusOK {
		return false, "range_contract_violation:http_200_whole_file_fallback"
	}
	if resp.StatusCode != http.StatusPartialContent {
		return false, fmt.Sprintf("unexpected_http_status_%d", resp.StatusCode)
	}
	enc := strings.TrimSpace(resp.Header.Get("Content-Encoding"))
	if enc != "" && !strings.EqualFold(enc, "identity") {
		return false, fmt.Sprintf("range_contract_violation:unexpected_content_encoding_%s", enc)
	}
	cr := strings.TrimSpace(resp.Header.Get("Content-Range"))
	wantPrefix := fmt.Sprintf("bytes 0-%d/", expectedBytes-1)
	if !strings.HasPrefix(cr, wantPrefix) {
		return false, fmt.Sprintf("range_contract_violation:bad_content_range_%q", cr)
	}
	totStr := strings.TrimSpace(strings.TrimPrefix(cr, wantPrefix))
	if totStr == "" {
		return false, "range_contract_violation:missing_content_range_total"
	}
	if totStr != "*" {
		tot, err := strconv.ParseInt(totStr, 10, 64)
		if err != nil || tot < expectedBytes {
			return false, fmt.Sprintf("range_contract_violation:invalid_total_%q", totStr)
		}
	}
	if resp.ContentLength >= 0 && resp.ContentLength != expectedBytes {
		return false, fmt.Sprintf("range_contract_violation:content_length_%d_want_%d", resp.ContentLength, expectedBytes)
	}
	return true, ""
}

type staticConnConfig struct {
	proxyConfigured  bool
	proxyAddr        string
	caCertConfigured bool
	tlsServerName    string
}

func executeRangePhase(
	parentCtx context.Context,
	client *http.Client,
	reg *dialRegistry,
	scfg staticConnConfig,
	phase string,
	arm string,
	targetURL string,
	reqBytes int64,
	timeoutSec float64,
	expectedProto string,
	abortFlag *atomic.Bool,
	abortReasonVal *atomic.Value,
) phaseResult {
	pid := os.Getpid()
	tStart := nowSec()
	res := phaseResult{
		Phase:          phase,
		Arm:            arm,
		WorkerKind:     "go",
		GoVersion:      runtime.Version(),
		GoPID:          pid,
		TaskStartTs:    tStart,
		RequestedBytes: reqBytes,
	}

	if timeoutSec <= 0.001 {
		res.TaskEndTs = nowSec()
		res.AbortedExternally = true
		res.Status = "aborted_external"
		res.FailureReason = "zero_remaining_phase_budget"
		return res
	}

	ctx, cancel := context.WithTimeout(parentCtx, time.Duration(timeoutSec*float64(time.Second)))
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		res.TaskEndTs = nowSec()
		res.Status = "failed"
		res.FailureReason = "invalid_request_url"
		return res
	}
	req.Header.Set("Range", fmt.Sprintf("bytes=0-%d", reqBytes-1))
	req.Header.Set("Accept-Encoding", "identity")

	var trMu sync.Mutex
	ts := traceSummary{
		ProxyConfigured:  scfg.proxyConfigured,
		ProxyAddr:        scfg.proxyAddr,
		CACertConfigured: scfg.caCertConfigured,
		TLSServerName:    scfg.tlsServerName,
	}
	var firstMonoNs atomic.Int64
	var firstWallTs atomic.Value
	var cStartMono time.Time
	var tlsStartMono time.Time

	startMono := time.Now()
	dlStartWall := nowSec()
	res.DownloadStartTs = &dlStartWall

	ct := &httptrace.ClientTrace{
		GetConn: func(hostPort string) {
			t := nowSec()
			trMu.Lock()
			ts.GetConnHostPort = hostPort
			ts.GetConnTs = t
			trMu.Unlock()
		},
		ConnectStart: func(_, _ string) {
			t := nowSec()
			trMu.Lock()
			ts.ConnectCount++
			if ts.ConnectStartTs == 0 {
				ts.ConnectStartTs = t
			}
			cStartMono = time.Now()
			trMu.Unlock()
		},
		ConnectDone: func(_, _ string, err error) {
			t := nowSec()
			trMu.Lock()
			ts.ConnectDoneTs = t
			if !cStartMono.IsZero() {
				ts.ConnectMs += float64(time.Since(cStartMono).Microseconds()) / 1000.0
			}
			if err != nil {
				ts.ConnectErr = err.Error()
			}
			trMu.Unlock()
		},
		TLSHandshakeStart: func() {
			t := nowSec()
			trMu.Lock()
			ts.TLSHandshakeCount++
			if ts.TLSStartTs == 0 {
				ts.TLSStartTs = t
			}
			tlsStartMono = time.Now()
			trMu.Unlock()
		},
		TLSHandshakeDone: func(cs tls.ConnectionState, err error) {
			t := nowSec()
			trMu.Lock()
			ts.TLSDoneTs = t
			if !tlsStartMono.IsZero() {
				ts.TLSHandshakeMs += float64(time.Since(tlsStartMono).Microseconds()) / 1000.0
			}
			ts.TLSVersion = tlsVersionName(cs.Version)
			ts.TLSALPN = cs.NegotiatedProtocol
			if err == nil && len(cs.PeerCertificates) > 0 {
				ts.TLSPeerSubject = cs.PeerCertificates[0].Subject.String()
			}
			if err != nil {
				ts.TLSErr = err.Error()
			}
			trMu.Unlock()
		},
		GotConn: func(info httptrace.GotConnInfo) {
			t := nowSec()
			la, ra := "", ""
			if info.Conn != nil {
				if info.Conn.LocalAddr() != nil {
					la = info.Conn.LocalAddr().String()
				}
				if info.Conn.RemoteAddr() != nil {
					ra = info.Conn.RemoteAddr().String()
				}
			}
			dm := reg.lookup(la, ra)
			trMu.Lock()
			ts.GotConnFired = true
			ts.GotConnTs = t
			ts.Reused = info.Reused
			ts.WasIdle = info.WasIdle
			ts.IdleTimeMs = float64(info.IdleTime.Microseconds()) / 1000.0
			ts.LocalAddr = la
			ts.RemoteAddr = ra
			ts.DialSeq = dm.seq
			ts.ConnID = dm.connID
			trMu.Unlock()
		},
		WroteRequest: func(info httptrace.WroteRequestInfo) {
			trMu.Lock()
			ts.WroteRequestCount++
			if info.Err != nil {
				ts.WroteRequestErr = info.Err.Error()
			}
			trMu.Unlock()
		},
		GotFirstResponseByte: func() {
			ns := time.Since(startMono).Nanoseconds()
			if ns < 1 {
				ns = 1
			}
			if firstMonoNs.CompareAndSwap(0, ns) {
				firstWallTs.Store(nowSec())
			}
		},
		PutIdleConn: func(err error) {
			trMu.Lock()
			ts.PutIdleConnFired = true
			if err != nil {
				ts.PutIdleConnErr = err.Error()
			}
			trMu.Unlock()
		},
	}

	resp, doErr := client.Do(req.WithContext(httptrace.WithClientTrace(req.Context(), ct)))
	if fbAny := firstWallTs.Load(); fbAny != nil {
		fb := fbAny.(float64)
		res.FirstByteTs = &fb
		trMu.Lock()
		ts.FirstByteTs = fb
		trMu.Unlock()
	}
	if ns := firstMonoNs.Load(); ns > 0 {
		res.TTFBSec = float64(ns) / 1e9
		res.TTFBMs = float64(ns) / 1e6
	}

	getAbortReason := func(fallback string) string {
		if v := abortReasonVal.Load(); v != nil {
			if s, ok := v.(string); ok && s != "" {
				return s
			}
		}
		return fallback
	}

	if doErr != nil {
		dlEnd := max(dlStartWall, nowSec())
		res.DownloadEndTs = &dlEnd
		res.TaskEndTs = dlEnd
		res.FullSec = time.Since(startMono).Seconds()
		res.AbortedExternally = abortFlag.Load()
		trMu.Lock()
		ts.RetriedInTransport = ts.WroteRequestCount > 1 || ts.ConnectCount > 1
		res.Trace = ts
		trMu.Unlock()
		if res.AbortedExternally {
			res.Status = "aborted_external"
			res.FailureReason = getAbortReason("aborted_by_coordinator_signal")
		} else if errors.Is(ctx.Err(), context.DeadlineExceeded) || os.IsTimeout(doErr) {
			res.Status = "timeout"
			res.FailureReason = "request_timeout_before_headers"
		} else {
			res.Status = "failed"
			res.FailureReason = fmt.Sprintf("do_error:%v", doErr)
		}
		return res
	}

	res.HTTPStatus = resp.StatusCode
	res.HTTPProto = resp.Proto
	res.ContentRange = resp.Header.Get("Content-Range")
	res.ContentEncoding = resp.Header.Get("Content-Encoding")

	okHdr, hdrReason := validate206RangeHeaders(resp, reqBytes, expectedProto)
	if !okHdr {
		_ = resp.Body.Close()
		dlEnd := max(dlStartWall, nowSec())
		res.DownloadEndTs = &dlEnd
		res.TaskEndTs = dlEnd
		res.FullSec = time.Since(startMono).Seconds()
		trMu.Lock()
		ts.RetriedInTransport = ts.WroteRequestCount > 1 || ts.ConnectCount > 1
		res.Trace = ts
		trMu.Unlock()
		res.Status = "failed"
		res.FailureReason = hdrReason
		return res
	}

	limited := io.LimitReader(resp.Body, reqBytes+1)
	buf := make([]byte, 16*1024)
	var rx int64
	var lastPktWall float64
	var readErr error
	for {
		n, rErr := limited.Read(buf)
		if n > 0 {
			rx += int64(n)
			lastPktWall = nowSec()
		}
		if rErr != nil {
			if errors.Is(rErr, io.EOF) {
				readErr = nil
			} else {
				readErr = rErr
			}
			break
		}
	}
	_ = resp.Body.Close()

	if lastPktWall > 0 {
		lp := lastPktWall
		res.LastPacketTs = &lp
	}

	fullDur := time.Since(startMono).Seconds()
	if fullDur <= 0 {
		fullDur = 1e-6
	}
	dlEnd := max(dlStartWall, nowSec())
	res.DownloadEndTs = &dlEnd
	res.TaskEndTs = dlEnd
	res.ReceivedBytes = rx
	res.FullSec = fullDur
	res.AbortedExternally = abortFlag.Load()

	if res.TTFBSec > 0 && fullDur > res.TTFBSec {
		res.BodySec = fullDur - res.TTFBSec
	} else {
		res.BodySec = max(1e-6, fullDur)
	}
	if rx > 0 {
		res.FullMbps = float64(rx) * 8.0 / 1e6 / fullDur
		res.BodyMbps = float64(rx) * 8.0 / 1e6 / res.BodySec
	}

	trMu.Lock()
	ts.RetriedInTransport = ts.WroteRequestCount > 1 || ts.ConnectCount > 1
	res.Trace = ts
	trMu.Unlock()

	if res.AbortedExternally {
		res.Status = "aborted_external"
		res.FailureReason = fmt.Sprintf("%s_after_%d_bytes", getAbortReason("aborted_by_coordinator"), rx)
		return res
	}
	if readErr != nil {
		if rx > 0 && rx < reqBytes {
			res.Status = "partial"
			res.FailureReason = fmt.Sprintf("incomplete_%d_of_%d:%v", rx, reqBytes, readErr)
		} else if errors.Is(ctx.Err(), context.DeadlineExceeded) || os.IsTimeout(readErr) {
			res.Status = "timeout"
			res.FailureReason = "body_read_timeout"
		} else {
			res.Status = "failed"
			res.FailureReason = fmt.Sprintf("body_read_error:%v", readErr)
		}
		return res
	}
	if rx != reqBytes {
		if rx > 0 && rx < reqBytes {
			res.Status = "partial"
			res.FailureReason = fmt.Sprintf("incomplete_%d_of_%d_eof", rx, reqBytes)
		} else {
			res.Status = "failed"
			res.FailureReason = fmt.Sprintf("byte_count_mismatch:got_%d_want_%d", rx, reqBytes)
		}
		return res
	}

	res.Status = "ok"
	res.FailureReason = ""
	return res
}

func evaluateReuseExpectation(arm string, warmup phaseResult, formal phaseResult) (bool, string) {
	if warmup.Status != "ok" {
		return false, fmt.Sprintf("warmup_not_ok:%s", warmup.Status)
	}
	if arm == "B" {
		if !formal.Trace.GotConnFired {
			return false, "arm_b_formal_never_got_conn"
		}
		if !formal.Trace.Reused {
			if formal.Trace.ConnectCount > 0 {
				return false, "arm_b_transparent_reconnect_new_conn"
			}
			return false, "arm_b_got_conn_not_marked_reused"
		}
		if warmup.Trace.ConnID == "" || formal.Trace.ConnID != warmup.Trace.ConnID {
			return false, "arm_b_conn_id_mismatch_with_warmup"
		}
		if formal.Trace.ConnectCount != 0 {
			return false, "arm_b_unexpected_new_tcp_dial"
		}
		if formal.Status != "ok" {
			return false, fmt.Sprintf("arm_b_reused_conn_formal_not_ok:%s", formal.Status)
		}
		return true, ""
	}

	if formal.Trace.Reused {
		return false, "arm_a_unexpected_conn_reused_flag"
	}
	if warmup.Trace.ConnID != "" && formal.Trace.ConnID == warmup.Trace.ConnID {
		return false, "arm_a_reused_same_conn_id_as_warmup"
	}
	if formal.Trace.ConnectCount < 1 {
		return false, "arm_a_missing_new_tcp_dial"
	}
	if formal.Status != "ok" {
		return false, fmt.Sprintf("arm_a_new_conn_formal_not_ok:%s", formal.Status)
	}
	return true, ""
}

func emitJSONLine(v any) {
	b, err := json.Marshal(v)
	if err == nil {
		fmt.Println(string(b))
	}
}

func main() {
	versionOnly := flag.Bool("version", false, "Print Go worker version info as JSON and exit")
	armFlag := flag.String("arm", "A", "Experiment arm: A (close idle after warmup, force new conn) or B (keep & reuse warmup conn)")
	urlFlag := flag.String("url", "", "Target HTTP/HTTPS URL")
	proxyFlag := flag.String("proxy-url", "", "Optional HTTP proxy URL (e.g. http://127.0.0.1:<xray_port>)")
	warmupBytes := flag.Int64("warmup-bytes", 4096, "Exact Range bytes for micro warm-up")
	formalBytes := flag.Int64("formal-bytes", 50000000, "Exact Range bytes for formal download")
	gapMs := flag.Int("gap-ms", 200, "Identical inter-request pause in milliseconds between warmup close and formal start")
	warmupTimeoutSec := flag.Float64("warmup-timeout-sec", 6.0, "Warm-up request timeout seconds")
	formalTimeoutSec := flag.Float64("formal-timeout-sec", 15.0, "Formal request timeout seconds")
	expectProto := flag.String("expect-proto", "HTTP/1.1", "Required HTTP response protocol version")
	transportPath := flag.String("transport-path", "go-http1.1->loopback-proxy->loopback-origin", "Recorded transport path label")
	pinnedEndpoint := flag.String("endpoint", "EP-loopback", "Pinned anonymized endpoint:port")
	generation := flag.String("generation", "G-offline", "Pinned manifest generation")
	blockIdx := flag.Int("block-index", 1, "1-based block index")
	slotIdx := flag.Int("slot-in-block", 1, "1-based slot index within block (1..4)")
	caCertFile := flag.String("ca-cert-file", "", "Optional PEM CA certificate file for strict TLS verification")
	tlsServerName := flag.String("tls-server-name", "", "Optional explicit TLS ServerName")
	gateAfterWarmup := flag.Bool("gate-after-warmup", false, "Wait for coordinator PROCEED [formal_budget_ms] or ABORT after warmup_done")
	loopbackOnly := flag.Bool("loopback-only", true, "Safety fence: forbid any non-loopback target or proxy address")
	flag.Parse()

	if flag.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "error: unexpected positional arguments (boolean flags require --flag=true|false): %v\n", flag.Args())
		os.Exit(2)
	}

	if *versionOnly {
		emitJSONLine(map[string]any{
			"workerKind": "go",
			"goVersion":  runtime.Version(),
			"goos":       runtime.GOOS,
			"goarch":     runtime.GOARCH,
		})
		return
	}

	arm := strings.ToUpper(strings.TrimSpace(*armFlag))
	if arm != "A" && arm != "B" {
		fmt.Fprintln(os.Stderr, "invalid --arm: must be A or B")
		os.Exit(2)
	}
	if strings.TrimSpace(*urlFlag) == "" || *warmupBytes <= 0 || *formalBytes <= 0 {
		fmt.Fprintln(os.Stderr, "missing --url or invalid byte sizes")
		os.Exit(2)
	}
	if *loopbackOnly {
		if !isLoopbackHost(*urlFlag) || !isLoopbackHost(*proxyFlag) {
			fmt.Fprintln(os.Stderr, "SAFETY FENCE: --loopback-only=true forbids non-loopback URL or proxy")
			os.Exit(4)
		}
	}

	pid := os.Getpid()
	reg := newDialRegistry(pid)
	dialer := &net.Dialer{
		Timeout:   6 * time.Second,
		KeepAlive: 30 * time.Second,
	}

	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		NextProtos:         []string{"http/1.1"},
		InsecureSkipVerify: false,
	}
	if strings.TrimSpace(*tlsServerName) != "" {
		tlsCfg.ServerName = strings.TrimSpace(*tlsServerName)
	}
	caConfigured := false
	if strings.TrimSpace(*caCertFile) != "" {
		pemBytes, err := os.ReadFile(*caCertFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "failed reading --ca-cert-file: %v\n", err)
			os.Exit(2)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			fmt.Fprintln(os.Stderr, "invalid PEM in --ca-cert-file")
			os.Exit(2)
		}
		tlsCfg.RootCAs = pool
		caConfigured = true
	}

	tr := &http.Transport{
		DialContext:         reg.wrapDialer(dialer),
		TLSClientConfig:     tlsCfg,
		DisableCompression:  true,
		DisableKeepAlives:   false,
		ForceAttemptHTTP2:   false,
		TLSNextProto:        make(map[string]func(authority string, c *tls.Conn) http.RoundTripper),
		MaxIdleConns:        1,
		MaxIdleConnsPerHost: 1,
		MaxConnsPerHost:     1,
		IdleConnTimeout:     30 * time.Second,
		TLSHandshakeTimeout: 6 * time.Second,
	}

	proxyConfigured := false
	proxyAddr := ""
	if strings.TrimSpace(*proxyFlag) != "" {
		pu, err := url.Parse(*proxyFlag)
		if err != nil || pu.Host == "" {
			fmt.Fprintln(os.Stderr, "invalid --proxy-url")
			os.Exit(2)
		}
		tr.Proxy = http.ProxyURL(pu)
		proxyConfigured = true
		proxyAddr = pu.Host
	}
	defer tr.CloseIdleConnections()

	scfg := staticConnConfig{
		proxyConfigured:  proxyConfigured,
		proxyAddr:        proxyAddr,
		caCertConfigured: caConfigured,
		tlsServerName:    tlsCfg.ServerName,
	}

	client := &http.Client{
		Transport: tr,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	rootCtx, rootCancel := context.WithCancel(context.Background())
	defer rootCancel()
	var abortFlag atomic.Bool
	var abortReasonVal atomic.Value
	abortReasonVal.Store("")
	proceedCh := make(chan float64, 1)

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		<-sigCh
		if abortReasonVal.Load().(string) == "" {
			abortReasonVal.Store("aborted_by_os_signal")
		}
		abortFlag.Store(true)
		rootCancel()
	}()

	go func() {
		sc := bufio.NewScanner(os.Stdin)
		for sc.Scan() {
			txt := strings.TrimSpace(sc.Text())
			if txt == "" {
				continue
			}
			up := strings.ToUpper(txt)
			if strings.HasPrefix(up, "ABORT") {
				rsn := strings.TrimSpace(txt[len("ABORT"):])
				if rsn == "" {
					rsn = "aborted_by_coordinator_stdin"
				}
				abortReasonVal.Store(rsn)
				abortFlag.Store(true)
				rootCancel()
				return
			}
			if strings.HasPrefix(up, "PROCEED") {
				arg := strings.TrimSpace(txt[len("PROCEED"):])
				remSec := -1.0
				if arg != "" {
					if ms, err := strconv.ParseFloat(arg, 64); err == nil && ms > 0 {
						remSec = ms / 1000.0
					}
				}
				select {
				case proceedCh <- remSec:
				default:
				}
			}
		}
	}()

	warmRes := executeRangePhase(
		rootCtx, client, reg, scfg, "warmup", arm, *urlFlag, *warmupBytes, *warmupTimeoutSec, *expectProto, &abortFlag, &abortReasonVal,
	)
	emitJSONLine(map[string]any{
		"event":       "warmup_done",
		"workerKind":  "go",
		"goVersion":   runtime.Version(),
		"arm":         arm,
		"blockIndex":  *blockIdx,
		"slotInBlock": *slotIdx,
		"goPid":       pid,
		"warmup":      warmRes,
	})

	idleClosed := false
	gapActualMs := 0.0
	var formRes phaseResult
	effectiveFormalTimeout := *formalTimeoutSec

	getAbortReason := func(fallback string) string {
		if s, ok := abortReasonVal.Load().(string); ok && s != "" {
			return s
		}
		return fallback
	}

	if abortFlag.Load() {
		now := nowSec()
		formRes = phaseResult{
			Phase:             "formal",
			Arm:               arm,
			WorkerKind:        "go",
			GoVersion:         runtime.Version(),
			GoPID:             pid,
			TaskStartTs:       now,
			TaskEndTs:         now,
			RequestedBytes:    *formalBytes,
			ReceivedBytes:     0,
			Status:            "aborted_before_formal",
			FailureReason:     getAbortReason("aborted_during_warmup"),
			AbortedExternally: true,
		}
	} else if warmRes.Status != "ok" {
		now := nowSec()
		formRes = phaseResult{
			Phase:          "formal",
			Arm:            arm,
			WorkerKind:     "go",
			GoVersion:      runtime.Version(),
			GoPID:          pid,
			TaskStartTs:    now,
			TaskEndTs:      now,
			RequestedBytes: *formalBytes,
			ReceivedBytes:  0,
			Status:         "skipped_warmup_failed",
			FailureReason:  "warmup_failed:" + warmRes.FailureReason,
		}
	} else {
		if *gateAfterWarmup {
			select {
			case <-rootCtx.Done():
			case remSec := <-proceedCh:
				if remSec > 0 && remSec < effectiveFormalTimeout {
					effectiveFormalTimeout = remSec
				}
			}
		}

		if abortFlag.Load() {
			now := nowSec()
			formRes = phaseResult{
				Phase:             "formal",
				Arm:               arm,
				WorkerKind:        "go",
				GoVersion:         runtime.Version(),
				GoPID:             pid,
				TaskStartTs:       now,
				TaskEndTs:         now,
				RequestedBytes:    *formalBytes,
				ReceivedBytes:     0,
				Status:            "aborted_before_formal",
				FailureReason:     getAbortReason("aborted_at_post_warmup_gate"),
				AbortedExternally: true,
			}
		} else {
			gapStart := time.Now()
			if *gapMs > 0 {
				select {
				case <-rootCtx.Done():
				case <-time.After(time.Duration(*gapMs) * time.Millisecond):
				}
			}
			gapActualMs = float64(time.Since(gapStart).Microseconds()) / 1000.0

			if abortFlag.Load() {
				now := nowSec()
				formRes = phaseResult{
					Phase:             "formal",
					Arm:               arm,
					WorkerKind:        "go",
					GoVersion:         runtime.Version(),
					GoPID:             pid,
					TaskStartTs:       now,
					TaskEndTs:         now,
					RequestedBytes:    *formalBytes,
					ReceivedBytes:     0,
					Status:            "aborted_before_formal",
					FailureReason:     getAbortReason("aborted_during_inter_request_gap"),
					AbortedExternally: true,
				}
			} else {
				if arm == "A" {
					tr.CloseIdleConnections()
					tr.DisableKeepAlives = true
					idleClosed = true
				}
				formRes = executeRangePhase(
					rootCtx, client, reg, scfg, "formal", arm, *urlFlag, *formalBytes, effectiveFormalTimeout, *expectProto, &abortFlag, &abortReasonVal,
				)
			}
		}
	}

	tr.CloseIdleConnections()

	met, mismatch := evaluateReuseExpectation(arm, warmRes, formRes)
	out := trialOutput{
		Event:                "trial_complete",
		WorkerKind:           "go",
		GoVersion:            runtime.Version(),
		Arm:                  arm,
		BlockIndex:           *blockIdx,
		SlotInBlock:          *slotIdx,
		GoPID:                pid,
		TransportPath:        *transportPath,
		ExpectedHTTPProto:    *expectProto,
		PinnedEndpoint:       *pinnedEndpoint,
		Generation:           *generation,
		GapConfiguredMs:      *gapMs,
		GapActualMs:          gapActualMs,
		IdleClosedBeforeForm: idleClosed,
		Warmup:               warmRes,
		Formal:               formRes,
		ReuseExpectationMet:  met,
		ReuseMismatchReason:  mismatch,
	}
	emitJSONLine(out)
}
