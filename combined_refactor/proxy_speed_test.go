package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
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

func TestUnifiedDownloadLedger72hRetentionPreemptedHalfTransferAndHashParity(t *testing.T) {
	leaseDir := t.TempDir()
	t.Setenv("CFDATA_LEASE_DIR", leaseDir)

	// 1) Exceed old 96-record and 2-hour limits: write 140 records across 18 hours, including preempted half-transfers
	baseTs := 1798560000.125
	for i := 1; i <= 140; i++ {
		tStart := baseTs + float64(i)*450.0
		dlStart := tStart + 0.350
		fbTs := dlStart + 0.420
		dlEnd := dlStart + 2.850
		tEnd := dlEnd + 0.020
		isPre := (i == 42 || i == 105)
		st := "ok"
		rsn := ""
		rx := int64(50_000_000)
		if isPre {
			st = "preempted"
			rsn = "preempted_by_fault_priority"
			rx = 14_250_000
		}
		appendProxyDownloadLedger(proxyLedgerWriteArgs{
			Category:        "nsb-scan",
			RoundIndex:      (i % 3) + 1,
			TaskStartTs:     tStart,
			TaskEndTs:       tEnd,
			DownloadStartTs: &dlStart,
			FirstByteTs:     &fbTs,
			DownloadEndTs:   &dlEnd,
			RequestedBytes:  50_000_000,
			ReceivedBytes:   rx,
			HTTPStatus:      206,
			ExitCode:        boolToExitCode(isPre),
			Status:          st,
			FailureReason:   rsn,
			Preempted:       isPre,
			Endpoint:        fmt.Sprintf("198.51.100.%d:443", (i%50)+1),
			Generation:      1798570253,
			ScheduleSlot:    "2026-12-30 02:30",
		})
	}

	metaRaw, err := os.ReadFile(filepath.Join(leaseDir, "download-ledger-meta.json"))
	if err != nil {
		t.Fatal(err)
	}
	var meta proxyLedgerMeta
	if err := json.Unmarshal(metaRaw, &meta); err != nil {
		t.Fatal(err)
	}
	if meta.LastSeq != 140 || meta.FirstRetainedSeq != 1 || meta.RetainedCount != 140 || meta.EvictedByAgeCount != 0 || meta.EvictedByCapCount != 0 {
		t.Fatalf("expected all 140 records across 18h retained without 96/2h eviction, got meta=%+v", meta)
	}

	ledgerRaw, err := os.ReadFile(filepath.Join(leaseDir, "download-ledger.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	// Verify zero raw endpoint IPs or raw numeric generation leaked into ledger
	if strings.Contains(string(ledgerRaw), "198.51.100.") || strings.Contains(string(ledgerRaw), "1798570253") {
		t.Fatal("raw endpoint IP or raw numeric generation leaked into download-ledger.jsonl")
	}

	lines := strings.Split(strings.TrimSpace(string(ledgerRaw)), "\n")
	if len(lines) != 140 {
		t.Fatalf("expected 140 JSONL lines, got %d", len(lines))
	}
	prevH := "GENESIS"
	preemptCount := 0
	for idx, ln := range lines {
		var r proxyLedgerRecord
		if err := json.Unmarshal([]byte(ln), &r); err != nil {
			t.Fatalf("line %d unmarshal: %v", idx, err)
		}
		if r.Seq != idx+1 || r.PrevHash != prevH || r.RecordHash != computeProxyLedgerRecordHash(r) {
			t.Fatalf("hash chain or seq broken at %d: %+v (expected prev=%s)", idx+1, r, prevH)
		}
		if r.DownloadStartTs == nil || r.DownloadEndTs == nil || !(*r.DownloadStartTs > r.TaskStartTs && *r.DownloadEndTs < r.TaskEndTs) {
			t.Fatalf("expected distinct taskStart..taskEnd vs downloadStart..downloadEnd at seq=%d: %+v", r.Seq, r)
		}
		if r.Preempted {
			preemptCount++
			if r.Status != "preempted" || r.ReceivedBytes != 14_250_000 || r.RequestedBytes != 50_000_000 {
				t.Fatalf("unexpected preempted half-transfer fields: %+v", r)
			}
		}
		prevH = r.RecordHash
	}
	if preemptCount != 2 {
		t.Fatalf("expected 2 preempted half-transfers recorded, got %d", preemptCount)
	}
}

func TestProxyLedgerConcurrencyCrashRecoveryDuplicateSeqLockTimeoutAndNonBlockingFaultCheck(t *testing.T) {
	leaseDir := t.TempDir()
	t.Setenv("CFDATA_LEASE_DIR", leaseDir)

	// 1. Concurrent appends from 12 goroutines x 5 records = 60 records -> zero duplicate seq, unbroken hash chain
	const workers = 12
	const perWorker = 5
	var wg sync.WaitGroup
	errCh := make(chan error, workers*perWorker)
	baseTs := 1798630000.0
	for w := 0; w < workers; w++ {
		wIdx := w
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < perWorker; j++ {
				ts := baseTs + float64(wIdx*10+j)
				ds := ts + 0.100
				de := ts + 0.850
				if err := appendProxyDownloadLedgerWithWait(proxyLedgerWriteArgs{
					Category:        "nsb-scan",
					RoundIndex:      (j % 3) + 1,
					TaskStartTs:     ts,
					TaskEndTs:       ts + 0.900,
					DownloadStartTs: &ds,
					DownloadEndTs:   &de,
					RequestedBytes:  50_000_000,
					ReceivedBytes:   50_000_000,
					HTTPStatus:      206,
					ExitCode:        0,
					Status:          "ok",
					Endpoint:        fmt.Sprintf("198.51.100.%d:443", wIdx+1),
					Generation:      1798630938,
					ScheduleSlot:    "2026-12-30 19:25",
				}, 3*time.Second); err != nil {
					errCh <- err
				}
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent ledger append error: %v", err)
	}

	ledgerPath := filepath.Join(leaseDir, "download-ledger.jsonl")
	metaPath := filepath.Join(leaseDir, "download-ledger-meta.json")
	readMeta := func() proxyLedgerMeta {
		raw, err := os.ReadFile(metaPath)
		if err != nil {
			t.Fatalf("read meta: %v", err)
		}
		var m proxyLedgerMeta
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatalf("unmarshal meta: %v", err)
		}
		return m
	}

	m60 := readMeta()
	if m60.LastSeq != 60 || !m60.CollectorHealthy || m60.DuplicateSeqConflictCount != 0 {
		t.Fatalf("unexpected post-concurrency meta: %+v", m60)
	}

	// 2. Simulate crash AFTER download-ledger.jsonl append/fsync BEFORE download-ledger-meta.json update (metadata lag!)
	lagRec := proxyLedgerRecord{
		Schema:         1,
		Seq:            61,
		PrevHash:       m60.LastHash,
		HostScope:      "measurement",
		Category:       "hk-watch",
		RoundIndex:     1,
		TaskStartTs:    baseTs + 500.0,
		TaskEndTs:      baseTs + 502.0,
		RequestedBytes: 50_000_000,
		ReceivedBytes:  50_000_000,
		HTTPStatus:     206,
		ExitCode:       0,
		Status:         "ok",
		AnonEndpoint:   anonProxyEndpoint("198.51.100.77:443"),
		AnonGen:        anonProxyGeneration(1798630938),
	}
	lagRec.RecordHash = computeProxyLedgerRecordHash(lagRec)
	lagBytes, _ := json.Marshal(lagRec)
	fLag, err := os.OpenFile(ledgerPath, os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fLag.Write(append(lagBytes, '\n'))
	_ = fLag.Close()
	// Note: meta.json STILL says LastSeq=60! Next append MUST recover seq=61 and write seq=62 (NO duplicate seq=61!)
	if err := appendProxyDownloadLedgerWithWait(proxyLedgerWriteArgs{
		Category:       "retest",
		RoundIndex:     1,
		TaskStartTs:    baseTs + 510.0,
		TaskEndTs:      baseTs + 511.5,
		RequestedBytes: 10_000_000,
		ReceivedBytes:  10_000_000,
		HTTPStatus:     206,
		Status:         "ok",
		Endpoint:       "198.51.100.78:443",
		Generation:     1798630938,
	}, 2*time.Second); err != nil {
		t.Fatalf("append after meta lag failed: %v", err)
	}
	m62 := readMeta()
	if m62.LastSeq != 62 || m62.RecoveredMetaLagCount < 1 || !m62.CollectorHealthy {
		t.Fatalf("expected LastSeq=62 & RecoveredMetaLagCount>=1 & CollectorHealthy=true, got %+v", m62)
	}

	// 3. Simulate torn trailing bytes (interrupted mid-write without '\n') -> truncated cleanly, next record gets seq=63
	fTorn, err := os.OpenFile(ledgerPath, os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fTorn.Write([]byte(`{"schema":1,"seq":63,"prevHash":"torn_incomplete_json`))
	_ = fTorn.Close()
	if err := appendProxyDownloadLedgerWithWait(proxyLedgerWriteArgs{
		Category:       "fault-check-403",
		RoundIndex:     1,
		TaskStartTs:    baseTs + 520.0,
		TaskEndTs:      baseTs + 521.2,
		RequestedBytes: 10_000_000,
		ReceivedBytes:  10_000_000,
		HTTPStatus:     206,
		Status:         "ok",
		Endpoint:       "198.51.100.79:443",
		Generation:     1798630938,
	}, 2*time.Second); err != nil {
		t.Fatalf("append after torn tail failed: %v", err)
	}
	m63 := readMeta()
	if m63.LastSeq != 63 || m63.TornTailRecoveredCount < 1 || !m63.CollectorHealthy {
		t.Fatalf("expected clean torn-tail recovery at seq=63, got %+v", m63)
	}

	// Verify all 63 persisted lines have unique contiguous seq 1..63 and unbroken hash chain
	raw63, err := os.ReadFile(ledgerPath)
	if err != nil {
		t.Fatal(err)
	}
	lines63 := strings.Split(strings.TrimSpace(string(raw63)), "\n")
	if len(lines63) != 63 {
		t.Fatalf("expected 63 valid lines after crash & torn-tail recovery, got %d", len(lines63))
	}
	prevH := "GENESIS"
	for idx, ln := range lines63 {
		var r proxyLedgerRecord
		if err := json.Unmarshal([]byte(ln), &r); err != nil {
			t.Fatalf("line %d invalid JSON: %v", idx+1, err)
		}
		if r.Seq != idx+1 || r.PrevHash != prevH || r.RecordHash != computeProxyLedgerRecordHash(r) {
			t.Fatalf("broken chain at seq=%d: %+v", idx+1, r)
		}
		prevH = r.RecordHash
	}

	// 4. Lock acquisition timeout MUST refuse to enter critical section unlocked, write anomaly sidecar,
	//    AND non-blocking appendProxyDownloadLedger MUST NOT block fault protection!
	sizeBeforeLockTest := len(raw63)
	unlockHold, err := acquireOSFileLock(filepath.Join(leaseDir, ".arbitrator.lock"), 500*time.Millisecond)
	if err != nil {
		t.Fatalf("failed to hold lock for timeout test: %v", err)
	}
	lockErr := appendProxyDownloadLedgerWithWait(proxyLedgerWriteArgs{
		Category:       "nsb-scan",
		RoundIndex:     1,
		TaskStartTs:    baseTs + 530.0,
		TaskEndTs:      baseTs + 531.0,
		RequestedBytes: 50_000_000,
		ReceivedBytes:  50_000_000,
		HTTPStatus:     206,
		Status:         "ok",
		Endpoint:       "198.51.100.80:443",
	}, 35*time.Millisecond)
	if !errors.Is(lockErr, errExclusiveLockTimeout) {
		unlockHold()
		t.Fatalf("expected errExclusiveLockTimeout, got %v", lockErr)
	}
	stLocked, _ := os.Stat(ledgerPath)
	if int(stLocked.Size()) != sizeBeforeLockTest {
		unlockHold()
		t.Fatalf("CRITICAL: ledger file was modified unlocked during lock timeout (%d -> %d)", sizeBeforeLockTest, stLocked.Size())
	}
	if _, anomErr := os.Stat(filepath.Join(leaseDir, "download-ledger-anomaly.json")); anomErr != nil {
		unlockHold()
		t.Fatalf("expected download-ledger-anomaly.json sidecar on lock timeout: %v", anomErr)
	}
	unlockHold()

	// 5. Inject content-differing duplicate seq=63 + corrupt JSON line -> MUST flag CollectorHealthy=false!
	conflictRec := lagRec
	conflictRec.Seq = 63
	conflictRec.ReceivedBytes = 12_345_678
	conflictRec.RecordHash = computeProxyLedgerRecordHash(conflictRec)
	cBytes, _ := json.Marshal(conflictRec)
	fBad, err := os.OpenFile(ledgerPath, os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fBad.Write(append(cBytes, '\n'))
	_, _ = fBad.Write([]byte("{corrupt_mid_line_json\n"))
	_ = fBad.Close()

	_ = touchProxyLedgerWatermark([]string{"nsb-scan"}, baseTs+600.0, 2*time.Second)
	mBad := readMeta()
	if mBad.CollectorHealthy || mBad.DuplicateSeqConflictCount < 1 || mBad.CorruptDroppedCount < 1 {
		t.Fatalf("expected CollectorHealthy=false with duplicate seq conflict and corrupt count, got %+v", mBad)
	}
}

func TestRound3ProductionPathGuardPanicsInTests(t *testing.T) {
	for _, prodDir := range []string{
		"/var/lib/cf-haproxy",
		"/opt/cfdata/runtime/.cfdata-leases",
		"/var/lib/cfdata-retest",
		"/etc/haproxy",
		"/run/lock/cf-haproxy-watchdog.lock",
	} {
		func(p string) {
			defer func() {
				r := recover()
				if r == nil {
					t.Fatalf("expected panic when Go test attempts to write production path %s", p)
				}
				if !strings.Contains(fmt.Sprint(r), "FORBIDDEN production path write") {
					t.Fatalf("unexpected panic message for %s: %v", p, r)
				}
			}()
			t.Setenv("CFDATA_LEASE_DIR", p)
			_ = touchProxyLedgerWatermark([]string{"nsb-scan"}, 1798600000.0, 100*time.Millisecond)
		}(prodDir)
	}
}

func TestRound3ProductionHeartbeatWiringOutageIntervalsAndRuntimeParity(t *testing.T) {
	leaseDir := t.TempDir()
	t.Setenv("CFDATA_LEASE_DIR", leaseDir)
	rtDir := t.TempDir()

	// Stage 4 unified co-installed binaries sharing one identical SHA-256
	unifiedPayload := []byte("unified-cfdata-v42-test-binary-payload")
	for _, binName := range []string{"cfdata", "cfdata-hk-watch", "cfdata-retest", "cfdata-challenge"} {
		if err := os.WriteFile(filepath.Join(rtDir, binName), unifiedPayload, 0755); err != nil {
			t.Fatal(err)
		}
	}

	t0 := 1798600000.0
	allSrcs := []string{"nsb-scan", "hk-watch", "retest", "fault-check-403"}
	if err := touchProxyLedgerWatermarkInRuntime(allSrcs, rtDir, t0, time.Second); err != nil {
		t.Fatalf("initial runtime heartbeat failed: %v", err)
	}

	readMeta := func() proxyLedgerMeta {
		raw, err := os.ReadFile(filepath.Join(leaseDir, "download-ledger-meta.json"))
		if err != nil {
			t.Fatal(err)
		}
		var m proxyLedgerMeta
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatal(err)
		}
		return m
	}

	m0 := readMeta()
	if m0.Schema != 3 || !m0.CollectorHealthy || len(m0.OutageIntervals) != 0 {
		t.Fatalf("unexpected initial meta: %+v", m0)
	}
	for _, src := range allSrcs {
		si, ok := m0.Sources[src]
		if !ok || !si.EntrypointVerified || !si.Healthy || si.LastHeartbeatTs != t0 {
			t.Fatalf("expected verified source %s at t0, got %+v", src, si)
		}
	}

	// Simulate 2-hour (7200s) collection outage followed by partial recovery of nsb-scan ONLY
	tRecover := t0 + 7200.0
	if err := touchProxyLedgerWatermarkInRuntime([]string{"nsb-scan"}, rtDir, tRecover, time.Second); err != nil {
		t.Fatalf("partial recovery heartbeat failed: %v", err)
	}
	mOut := readMeta()
	if mOut.MaxObservedHeartbeatGapSec != 7200.0 || len(mOut.OutageIntervals) != 1 {
		t.Fatalf("expected 7200s outage interval recorded, got gap=%v intervals=%+v", mOut.MaxObservedHeartbeatGapSec, mOut.OutageIntervals)
	}
	if mOut.ContinuousSinceTs == nil || *mOut.ContinuousSinceTs != tRecover {
		t.Fatalf("expected ContinuousSinceTs advanced to %v after 2h outage, got %v", tRecover, mOut.ContinuousSinceTs)
	}
	if mOut.Sources["hk-watch"].LastHeartbeatTs != t0 {
		t.Fatalf("expected unrecovered hk-watch LastHeartbeatTs to stay at %v, got %v", t0, mOut.Sources["hk-watch"].LastHeartbeatTs)
	}

	// Simulate binary version skew on cfdata-hk-watch (stale binary left behind during upgrade)
	if err := os.WriteFile(filepath.Join(rtDir, "cfdata-hk-watch"), []byte("OLD-STALE-HK-WATCH-BINARY"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := touchProxyLedgerWatermarkInRuntime(allSrcs, rtDir, tRecover+60.0, time.Second); err != nil {
		t.Fatal(err)
	}
	mSkew := readMeta()
	hkSkew := mSkew.Sources["hk-watch"]
	if hkSkew.EntrypointVerified || hkSkew.Healthy || hkSkew.LastHeartbeatTs != t0 {
		t.Fatalf("expected skewed cfdata-hk-watch to fail entrypoint verification without advancing heartbeat, got %+v", hkSkew)
	}

	// Also verify production scheduler helper heartbeatMeasurementLedger & runProbe wire into download-ledger-meta.json
	heartbeatMeasurementLedger(time.Unix(int64(tRecover+120), 0))
	t.Setenv("CFDATA_PROBE_ROLE", "retest")
	_ = runProbe(strings.NewReader("198.51.100.10:443\n"), &strings.Builder{}, 10_000_000, false)
	mProd := readMeta()
	if mProd.Sources["nsb-scan"].LastHeartbeatTs < tRecover+120.0 {
		t.Fatalf("expected heartbeatMeasurementLedger to advance nsb-scan heartbeat, got %v", mProd.Sources["nsb-scan"].LastHeartbeatTs)
	}
	if mProd.Sources["retest"].LastHeartbeatTs <= tRecover+60.0 {
		t.Fatalf("expected production runProbe(retest) to touch retest heartbeat, got %v", mProd.Sources["retest"].LastHeartbeatTs)
	}
}
