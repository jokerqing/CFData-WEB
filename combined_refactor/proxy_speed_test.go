package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestProxySpeedDownloadEvidence(t *testing.T) {
	for _, tc := range []struct {
		name    string
		status  int
		bytes   int64
		rangeOK bool
		valid   bool
	}{
		{"complete", 206, proxySpeedBytes, true, true},
		{"truncated", 206, proxySpeedBytes - 1, true, false},
		{"oversized", 206, proxySpeedBytes + 1, true, false},
		{"wrong-status", 200, proxySpeedBytes, true, false},
		{"wrong-range", 206, proxySpeedBytes, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Range") != fmt.Sprintf("bytes=0-%d", proxySpeedBytes-1) {
					t.Error("range missing")
				}
				if tc.rangeOK {
					w.Header().Set("Content-Range", fmt.Sprintf("bytes 0-%d/999999999", proxySpeedBytes-1))
				}
				w.WriteHeader(tc.status)
				block := make([]byte, 100_000)
				remaining := tc.bytes
				for remaining > 0 {
					n := min(remaining, int64(len(block)))
					if _, err := w.Write(block[:n]); err != nil {
						return
					}
					remaining -= n
				}
			}))
			defer server.Close()
			row, err := downloadProxySpeedRound(context.Background(), server.Client(), server.URL)
			if (err == nil) != tc.valid {
				t.Fatalf("valid=%v err=%v", tc.valid, err)
			}
			if tc.valid && (row.Bytes != proxySpeedBytes || row.Mbps <= 0) {
				t.Fatal("invalid throughput evidence")
			}
		})
	}
}

func TestProxySpeedCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := downloadProxySpeedRound(ctx, http.DefaultClient, "https://dl.google.com/test"); err == nil {
		t.Fatal("cancel ignored")
	}
}

func TestProxySpeedAbortsRoundThatCannotReachRequiredThroughput(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Range", fmt.Sprintf("bytes 0-%d/999999999", proxySpeedBytes-1))
		w.WriteHeader(http.StatusPartialContent)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	defer server.Close()
	client := server.Client()
	client.Timeout = 15 * time.Second
	start := time.Now()
	// 50 MB at 400 Mbps allows one second including connection and transfer.
	_, err := downloadProxySpeedRound(context.Background(), client, server.URL, 400)
	if err == nil || time.Since(start) > 2*time.Second {
		t.Fatalf("hopeless round did not stop at its throughput deadline: err=%v elapsed=%v", err, time.Since(start))
	}
}

func TestProxySpeedTriesAlternatePortAndKeepsItsWSEvidence(t *testing.T) {
	input := []iptestResult{{ipAddr: "192.0.2.1", port: 443}, {ipAddr: "192.0.2.1", port: 1891, wsDuration: 400 * time.Millisecond}, {ipAddr: "192.0.2.1", port: 1891}, {ipAddr: "192.0.2.2", port: 443}}
	selected, groups := groupProxySpeedCandidates(input)
	if len(selected) != 2 || len(groups["192.0.2.1"]) != 2 {
		t.Fatal("must retain alternate ports without counting the IP twice")
	}
	var attempted []int
	chosen, speed, speedErr := runProxySpeedAlternatives(context.Background(), groups["192.0.2.1"], 5, func(candidate iptestResult) (float64, string) {
		attempted = append(attempted, candidate.port)
		if candidate.port == 443 {
			return 0, "connection reset"
		}
		return 6 * 1024, ""
	})
	if fmt.Sprint(attempted) != "[443 1891]" || chosen.port != 1891 || chosen.wsDuration != 400*time.Millisecond || speed != 6*1024 || speedErr != "" {
		t.Fatalf("alternate endpoint evidence lost: %#v speed=%v err=%v attempted=%v", chosen, speed, speedErr, attempted)
	}
}

func TestProxyCandidatesCountDistinctPublicIPv4(t *testing.T) {
	results := []iptestResult{{ipAddr: "192.0.2.3", port: 443}, {ipAddr: "192.0.2.3", port: 8443}, {ipAddr: "192.0.2.4", port: 443}, {ipAddr: "127.0.0.1", port: 1234}, {ipAddr: "10.0.0.1", port: 443}, {ipAddr: "::1", port: 443}}
	filtered := uniqueProxySpeedCandidates(results)
	if len(filtered) != 2 || filtered[0].port != 443 {
		t.Fatalf("must count only distinct public IPv4: %#v", filtered)
	}
}

func TestProxySpeedUsesCandidateAndProductionTransport(t *testing.T) {
	cfg := proxySpeedConfig{Enabled: true, URI: "vless://test-user@192.0.2.5:443?security=tls&type=ws&sni=worker.example&host=worker.example&path=%2Fproxyip%3Drelay.example%3A443&fp=chrome&alpn=http%2F1.1"}
	data, err := proxySpeedXrayConfig(cfg, "192.0.2.2", 443, 12345)
	if err != nil {
		t.Fatal(err)
	}
	var value map[string]any
	if json.Unmarshal(data, &value) != nil {
		t.Fatal("invalid config")
	}
	for _, v := range []string{"192.0.2.2", "worker.example", "/proxyip=relay.example:443", "chrome", "127.0.0.1"} {
		if !strings.Contains(string(data), v) {
			t.Fatalf("missing %s", v)
		}
	}
	if strings.Contains(string(data), "192.0.2.5") {
		t.Fatal("measurement must dial candidate, not load balancer")
	}
}

func TestProxySpeedPublicationMinimumIsIndependentOfSearchTarget(t *testing.T) {
	t.Setenv("CFDATA_SOURCE_IP", "192.0.2.10")
	for _, count := range []int{0, 2, 3, 9, 10} {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			cfg := &cliConfig{nsbSpeedLimit: 10, nsbSpeedMin: 5, wsProbe: wsProbeConfig{Enabled: true, Attempts: 3, MaxLatencyMS: 800}}
			path := filepath.Join(t.TempDir(), "quality.json")
			old := []byte(`{"previous":"published"}`)
			if err := os.WriteFile(path, old, 0600); err != nil {
				t.Fatal(err)
			}
			started := time.Now().Add(-time.Second)
			var rows []cliResultRow
			for i := 0; i < count; i++ {
				ip := fmt.Sprintf("198.51.100.%d", i+1)
				endpoint := ip + ":443"
				proof := proxySpeedProof{Endpoint: endpoint, CheckedAt: time.Now().Unix(), MinimumMbps: 50, Rows: make([]proxySpeedRound, proxySpeedRounds)}
				proxySpeedProofs.Store(endpoint, proof)
				t.Cleanup(func() { proxySpeedProofs.Delete(endpoint) })
				rows = append(rows, cliResultRow{"ip": ip, "port": "443", "wsLatency": "500ms", "wsSuccessRate": "3/3"})
			}
			err := writeProxySpeedManifest(cfg, rows, started, path)
			data, readErr := os.ReadFile(path)
			if readErr != nil {
				t.Fatal(readErr)
			}
			if count < 3 {
				if err == nil || string(data) != string(old) {
					t.Fatalf("insufficient results must preserve previous publication: err=%v data=%s", err, data)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var manifest struct {
				SourceIP string
				Nodes    []proxySpeedProof `json:"nodes"`
			}
			if err := json.Unmarshal(data, &manifest); err != nil {
				t.Fatal(err)
			}
			if manifest.SourceIP != "192.0.2.10" {
				t.Fatal("measurement source mismatch")
			}
			if len(manifest.Nodes) != count {
				t.Fatalf("must publish actual results without padding to target: got %d want %d", len(manifest.Nodes), count)
			}
			if cfg.nsbSpeedLimit != 10 {
				t.Fatal("publication must not change search target")
			}
		})
	}
}

func TestChallengeDownload(t *testing.T) {
	for _, input := range []string{"", "localhost:443", "127.0.0.1:443", "10.0.0.1:443", "192.0.2.1:65536"} {
		if runChallengeProbe(strings.NewReader(input), &strings.Builder{}) {
			t.Fatal("invalid input accepted")
		}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Range") != "bytes=0-9999999" {
			t.Error("unexpected range")
		}
		w.Header().Set("Content-Range", "bytes 0-9999999/12000000")
		w.WriteHeader(206)
		w.Write(make([]byte, 10_000_000))
	}))
	defer srv.Close()
	row, err := downloadProxyRange(context.Background(), srv.Client(), srv.URL, 10_000_000)
	if err != nil || row.Bytes != 10_000_000 || row.Mbps != 80/row.Seconds {
		t.Fatal("invalid probe")
	}
}

func TestCandidateBudget(t *testing.T) {
	if probeTimeout(10_000_000) != 8*time.Second || probeTimeout(20_000_000) != 16*time.Second {
		t.Fatal("wrong transfer deadline")
	}
	if runRangeProbe(strings.NewReader("192.0.2.1:443"), &strings.Builder{}, 1) {
		t.Fatal("unexpected probe size")
	}
}

func TestTrialDeadlineAndTelemetry(t *testing.T) {
	if probeTimeout(proxySpeedBytes) != 20*time.Second || probeTimeout(20_000_000) != 16*time.Second || probeTimeout(10_000_000) != 8*time.Second {
		t.Fatal("probe budget changed")
	}
	if runRangeProbe(strings.NewReader("127.0.0.1:443"), &strings.Builder{}, proxySpeedBytes) {
		t.Fatal("legacy probe accepted trial size")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Range", "bytes 0-49999999/60000000")
		w.WriteHeader(206)
		w.Write([]byte("partial"))
	}))
	defer srv.Close()
	row, err := downloadProxyRange(context.Background(), srv.Client(), srv.URL, proxySpeedBytes)
	if err == nil || row.Mbps != 0 || row.ttfb <= 0 || row.ttfb > row.Seconds || row.Bytes != 7 {
		t.Fatal("invalid partial measurement")
	}
}

func TestSustainedDownload(t *testing.T) {
	for _, size := range []int64{100_000_000, 200_000_000} {
		if runRangeProbe(strings.NewReader("127.0.0.1:443"), &strings.Builder{}, size) {
			t.Fatal("unexpected regular mode")
		}
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Range") != fmt.Sprintf("bytes=0-%d", size-1) || r.Header.Get("Accept-Encoding") != "identity" {
				t.Error("range request")
			}
			w.Header().Set("Content-Range", fmt.Sprintf("bytes 0-%d/300000000", size-1))
			if r.URL.Path == "/bad" {
				w.Header().Set("Content-Encoding", "gzip")
			}
			w.WriteHeader(206)
			if r.URL.Path == "/bad" {
				return
			}
			chunk := make([]byte, 1_000_000)
			for n := int64(0); n < size; n += int64(len(chunk)) {
				if _, err := w.Write(chunk); err != nil {
					return
				}
			}
		}))
		row, err := downloadProxyRange(context.Background(), srv.Client(), srv.URL, size)
		if err != nil || row.Bytes != size || !(0 < row.ttfb && row.ttfb < row.midpoint && row.midpoint < row.Seconds) || row.Mbps <= 0 {
			t.Fatal(row, err)
		}
		if _, err = downloadProxyRange(context.Background(), srv.Client(), srv.URL+"/bad", size); err == nil {
			t.Fatal("compressed data accepted")
		}
		srv.Close()
	}
}

func TestPrioritizeProxySpeedCandidatesPreventsHKGStarvation(t *testing.T) {
	plain := []iptestResult{{ipAddr: "198.51.100.1", port: 443}, {ipAddr: "198.51.100.2", port: 443}}
	gotPlain := prioritizeProxySpeedCandidates(plain)
	if len(gotPlain) != 2 || gotPlain[0].ipAddr != "198.51.100.1" {
		t.Fatalf("unexpected reorder without colo: %#v", gotPlain)
	}

	var input []iptestResult
	for i := 1; i <= 25; i++ {
		input = append(input, iptestResult{
			ipAddr: fmt.Sprintf("198.51.%d.10", i), port: 443, dataCenter: "NRT",
			tcpDuration: 55 * time.Millisecond, wsDuration: 690 * time.Millisecond,
		})
	}
	for i := 1; i <= 4; i++ {
		input = append(input, iptestResult{
			ipAddr: fmt.Sprintf("203.0.%d.20", 110+i), port: 8443, dataCenter: "HKG",
			tcpDuration: 110 * time.Millisecond, wsDuration: 880 * time.Millisecond,
		})
	}
	for i := 1; i <= 5; i++ {
		input = append(input, iptestResult{
			ipAddr: fmt.Sprintf("104.16.%d.30", i), port: 443, dataCenter: "HKG",
			tcpDuration: 135 * time.Millisecond, wsDuration: 985 * time.Millisecond,
		})
	}
	ordered := prioritizeProxySpeedCandidates(input)
	if len(ordered) != len(input) {
		t.Fatalf("candidate count changed: got %d want %d", len(ordered), len(input))
	}
	hkgFront := 0
	for _, r := range ordered[:9] {
		if r.dataCenter == "HKG" {
			hkgFront++
		}
	}
	if hkgFront != 9 {
		t.Fatalf("expected 9 HKG candidates in front-queue, got %d", hkgFront)
	}
}

func TestDetectMeasurementSourceIPv4FallbackAndValidation(t *testing.T) {
	t.Setenv("CFDATA_SOURCE_IP", "bad-ip")
	if _, err := detectMeasurementSourceIPv4(); err == nil {
		t.Fatal("expected invalid CFDATA_SOURCE_IP to fail")
	}
	t.Setenv("CFDATA_SOURCE_IP", "192.0.2.19")
	if got, err := detectMeasurementSourceIPv4(); err != nil || got != "192.0.2.19" {
		t.Fatalf("got=%q err=%v", got, err)
	}
	t.Setenv("CFDATA_SOURCE_IP", "")
	if got, err := detectMeasurementSourceIPv4(); err != nil || (got != "" && strings.Count(got, ".") != 3) {
		t.Fatalf("unexpected auto-detected IPv4: got=%q err=%v", got, err)
	}
}

func TestL1TruncationPreservesRegionalDiversityAndAtomicManifestTags(t *testing.T) {
	// 1) 2,100 NRT entries at 45ms + 20 HKG entries at 135ms with resultLimit=2000:
	// HKG entries must survive L1 truncation rather than being sliced off before WS/L3!
	var scan []iptestResult
	for i := 0; i < 2100; i++ {
		scan = append(scan, iptestResult{
			ipAddr: fmt.Sprintf("198.18.%d.%d", (i/250)+1, (i%250)+1),
			port:   443, dataCenter: "NRT", locCode: "JP",
			tcpDuration: 45 * time.Millisecond, lossRate: 0,
		})
	}
	for i := 1; i <= 20; i++ {
		scan = append(scan, iptestResult{
			ipAddr: fmt.Sprintf("104.16.%d.10", i),
			port:   443, dataCenter: "HKG", locCode: "HK",
			tcpDuration: 135 * time.Millisecond, lossRate: 0,
		})
	}
	truncated := capNSBScanResultsPreservingRegions(scan, 2000)
	if len(truncated) != 2000 {
		t.Fatalf("got len=%d want 2000", len(truncated))
	}
	hkgKept := 0
	for _, r := range truncated {
		if r.dataCenter == "HKG" {
			hkgKept++
		}
	}
	if hkgKept < 16 {
		t.Fatalf("expected HKG candidates preserved across L1 2000 truncation, got %d", hkgKept)
	}

	// 2) Atomic manifest publication embeds dc & country per node in the same generation
	t.Setenv("CFDATA_SOURCE_IP", "192.0.2.19")
	cfg := &cliConfig{speedURL: googleProxySpeedURL, nsbSpeedMin: 4, wsProbe: wsProbeConfig{Enabled: true, Attempts: 3, MaxLatencyMS: 1200}}
	path := filepath.Join(t.TempDir(), "cfdata-proxy-quality.json")
	started := time.Now().Add(-time.Second)
	var rows []cliResultRow
	for i := 1; i <= 3; i++ {
		ip := fmt.Sprintf("104.16.%d.5", i)
		ep := ip + ":443"
		proof := proxySpeedProof{
			Endpoint: ep, CheckedAt: time.Now().Unix(), MinimumMbps: 95,
			Rows: make([]proxySpeedRound, proxySpeedRounds),
		}
		proxySpeedProofs.Store(ep, proof)
		t.Cleanup(func() { proxySpeedProofs.Delete(ep) })
		rows = append(rows, cliResultRow{
			"ip": ip, "port": "443", "dc": "HKG", "loc": "HK",
			"wsLatency": "960ms", "wsSuccessRate": "3/3",
		})
	}
	if err := writeProxySpeedManifest(cfg, rows, started, path); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		GeneratedAt int64             `json:"generatedAt"`
		Nodes       []proxySpeedProof `json:"nodes"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Nodes) != 3 || doc.Nodes[0].DC != "HKG" || doc.Nodes[0].Country != "HK" {
		t.Fatalf("expected atomic generation-bound dc/country on manifest nodes, got %+v", doc.Nodes)
	}
}

func TestSustainedDownloadRepeatedZeroTTFBRegressionAndLeaseArbitration(t *testing.T) {
	// 1) Rapid loopback sustained downloads must NEVER hit row.ttfb == 0 across 30 consecutive iterations
	const size = 100_000_000
	chunk := make([]byte, 2_000_000)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Range", fmt.Sprintf("bytes 0-%d/300000000", size-1))
		w.WriteHeader(206)
		for n := int64(0); n < size; n += int64(len(chunk)) {
			if _, err := w.Write(chunk); err != nil {
				return
			}
		}
	}))
	defer srv.Close()
	for iter := 0; iter < 30; iter++ {
		row, err := downloadProxyRange(context.Background(), srv.Client(), srv.URL, size)
		if err != nil || row.Bytes != size || !(0 < row.ttfb && row.ttfb < row.midpoint && row.midpoint < row.Seconds) || row.Mbps <= 0 {
			t.Fatalf("iter=%d row=%+v err=%v", iter, row, err)
		}
	}

	// 2) Cross-process lease & transfer window overlap detection between Go and Python schema
	leaseDir := t.TempDir()
	t.Setenv("CFDATA_LEASE_DIR", leaseDir)
	release := acquireProxyLease("nsb-scan", 30*time.Second)
	if !proxyIsBusyFor("hk-watch") || !proxyIsBusyFor("retest") {
		release()
		t.Fatal("expected hk-watch and retest to see busy while nsb-scan holds lease")
	}
	release()
	if proxyIsBusyFor("hk-watch") {
		t.Fatal("expected lease release to clear busy status")
	}
	base := time.Now()
	recordProxyTransferWindow("fault-check", base.Add(2*time.Second), base.Add(5*time.Second))
	if !proxyWindowOverlapped("hk-watch", base, base.Add(6*time.Second)) {
		t.Fatal("expected overlap with fault-check window")
	}
	if proxyWindowOverlapped("hk-watch", base.Add(7*time.Second), base.Add(10*time.Second)) {
		t.Fatal("unexpected overlap outside fault-check window")
	}
}

func TestSlotDeduplicationMonotonicGenerationFaultPreemptionAndScheduleRecovery(t *testing.T) {
	t.Setenv("CFDATA_SOURCE_IP", "192.0.2.19")
	dir := t.TempDir()
	manifestPath := filepath.Join(dir, "cfdata-proxy-quality.json")
	started := time.Now().Add(-2 * time.Second)
	var rows []cliResultRow
	for i := 1; i <= 3; i++ {
		ip := fmt.Sprintf("104.16.%d.9", i)
		ep := ip + ":443"
		proof := proxySpeedProof{
			Endpoint: ep, CheckedAt: time.Now().Unix(), MinimumMbps: 105,
			Rows: make([]proxySpeedRound, proxySpeedRounds),
		}
		proxySpeedProofs.Store(ep, proof)
		t.Cleanup(func() { proxySpeedProofs.Delete(ep) })
		rows = append(rows, cliResultRow{
			"ip": ip, "port": "443", "dc": "HKG", "loc": "HK",
			"wsLatency": "950ms", "wsSuccessRate": "3/3",
		})
	}

	// 1) Monotonic generation & slot deduplication: same slotKey can NEVER publish twice,
	// and a newer slot strictly advances generatedAt even if wall-clock is behind prevGen.
	futureGen := time.Now().Unix() + 100
	if err := os.WriteFile(manifestPath, []byte(fmt.Sprintf(`{"generatedAt":%d,"scheduleSlot":"2026-12-29 20:10"}`, futureGen)), 0600); err != nil {
		t.Fatal(err)
	}
	cfg1 := &cliConfig{speedURL: googleProxySpeedURL, nsbSpeedMin: 4, scheduleSlot: "2026-12-29 21:30", wsProbe: wsProbeConfig{Enabled: true, Attempts: 3, MaxLatencyMS: 1200}}
	if err := writeProxySpeedManifest(cfg1, rows, started, manifestPath); err != nil {
		t.Fatal(err)
	}
	if cfg1.publishedGen != futureGen+1 {
		t.Fatalf("expected strictly monotonic generation %d, got %d", futureGen+1, cfg1.publishedGen)
	}
	cfgDup := &cliConfig{speedURL: googleProxySpeedURL, nsbSpeedMin: 4, scheduleSlot: "2026-12-29 21:30", wsProbe: wsProbeConfig{Enabled: true, Attempts: 3, MaxLatencyMS: 1200}}
	if err := writeProxySpeedManifest(cfgDup, rows, started, manifestPath); err != errDuplicateScheduleSlot {
		t.Fatalf("expected errDuplicateScheduleSlot, got %v", err)
	}

	// 2) Interrupted schedule recovery evaluation: fresh interrupted slot recovers once;
	// already-published slot deduplicates; stale interrupted slot abandons safely.
	schedCfg := scheduleConfig{Enabled: true, Times: []string{"02:30", "12:30", "19:25", "20:10", "21:30"}}
	now := time.Date(2026, 12, 29, 21, 37, 25, 0, schedulerLocation())
	slotUnix := time.Date(2026, 12, 29, 21, 30, 0, 0, schedulerLocation()).Unix()

	freshDir := t.TempDir()
	saveScheduleRunState(filepath.Join(freshDir, "cfdata-schedule-state.json"), scheduleRunState{
		SlotKey: "2026-12-29 21:30", SlotUnix: slotUnix, Status: "in_flight", Phase: "l3_speed", Attempt: 1, StartedAt: slotUnix,
	})
	shouldRec, recState := evaluateInterruptedScheduleRecovery(schedCfg, freshDir, now)
	if !shouldRec || recState.Status != "interrupted" {
		t.Fatalf("expected fresh interrupted 21:30 slot to recover, got should=%v state=%+v", shouldRec, recState)
	}

	// Already published for same slot -> deduplicated skip
	if err := os.WriteFile(filepath.Join(freshDir, "cfdata-proxy-quality.json"),
		[]byte(fmt.Sprintf(`{"generatedAt":%d,"scheduleSlot":"2026-12-29 21:30"}`, slotUnix+500)), 0600); err != nil {
		t.Fatal(err)
	}
	shouldRecDup, dupState := evaluateInterruptedScheduleRecovery(schedCfg, freshDir, now)
	if shouldRecDup || dupState.Status != "published" {
		t.Fatalf("expected already-published slot to deduplicate, got should=%v state=%+v", shouldRecDup, dupState)
	}

	// Stale (>75m) interrupted slot -> abandoned safely preserving fallback pool
	staleDir := t.TempDir()
	saveScheduleRunState(filepath.Join(staleDir, "cfdata-schedule-state.json"), scheduleRunState{
		SlotKey: "2026-12-29 19:25", SlotUnix: slotUnix - 7200, Status: "interrupted", Phase: "l3_speed", Attempt: 1,
	})
	shouldRecStale, staleState := evaluateInterruptedScheduleRecovery(schedCfg, staleDir, now)
	if shouldRecStale || staleState.Status != "abandoned_stale" {
		t.Fatalf("expected stale slot to abandon cleanly, got should=%v state=%+v", shouldRecStale, staleState)
	}

	// 3) 40ms cooperative fault preemption cancels an in-flight background context immediately
	leaseDir := t.TempDir()
	t.Setenv("CFDATA_LEASE_DIR", leaseDir)
	var preempted atomic.Bool
	pCtx, stop := withFaultPreemption(context.Background(), &preempted)
	defer stop()
	clearPrio := requestProxyFaultPriority(5 * time.Second)
	defer clearPrio()
	select {
	case <-pCtx.Done():
	case <-time.After(300 * time.Millisecond):
		t.Fatal("withFaultPreemption did not cancel within 300ms of fault-priority request")
	}
	if !preempted.Load() {
		t.Fatal("expected preempted=true")
	}
}
