package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// This opt-in command runs separately from the scheduler. Its input and
// reports never pass through the public results or GitHub upload code.
type hkSample struct {
	Endpoint   string           `json:"endpoint"`
	Outcome    string           `json:"outcome"`
	Colo       string           `json:"colo,omitempty"`
	Handshakes int              `json:"handshakes"`
	AverageMS  float64          `json:"averageMs,omitempty"`
	StartedAt  int64            `json:"startedAt,omitempty"`
	FinishedAt int64            `json:"finishedAt,omitempty"`
	Overlap    bool             `json:"overlap,omitempty"`
	Proof      *proxySpeedProof `json:"proof,omitempty"`
}

type hkReport struct {
	Started  int64      `json:"startedAt"`
	Finished int64      `json:"finishedAt"`
	Samples  []hkSample `json:"samples"`
}

func hkList(data []byte) ([]string, error) {
	var ips []string
	if len(data) > 4096 || json.Unmarshal(data, &ips) != nil || len(ips) < 1 || len(ips) > 6 {
		return nil, fmt.Errorf("invalid private watch list")
	}
	seen := map[string]bool{}
	for _, ip := range ips {
		a, err := netip.ParseAddr(ip)
		if err != nil || !a.Is4() || a.IsPrivate() || !a.IsGlobalUnicast() || seen[ip] {
			return nil, fmt.Errorf("invalid watch address")
		}
		seen[ip] = true
	}
	return ips, nil
}

func hkColo(ctx context.Context, ip, host string) string {
	ep := net.JoinHostPort(ip, "443")
	tr := &http.Transport{TLSClientConfig: tlsConfigWithRootCAs(host), DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp4", ep)
		}}
	defer tr.CloseIdleConnections()
	c := http.Client{Transport: tr, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, "GET", "https://"+host+"/cdn-cgi/trace", nil)
	if err != nil {
		return ""
	}
	res, err := c.Do(req)
	if err != nil {
		return ""
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, 8193))
	if err != nil || len(body) > 8192 || res.StatusCode != 200 {
		return ""
	}
	fields := parseTraceResponse(string(body))
	if !strings.EqualFold(fields["h"], host) || len(fields["colo"]) != 3 {
		return ""
	}
	return fields["colo"]
}

func observeHK(ctx context.Context, ip string, ws wsProbeConfig) hkSample {
	s := hkSample{Endpoint: net.JoinHostPort(ip, "443"), Outcome: "route"}
	s.Colo = hkColo(ctx, ip, ws.Host)
	if s.Colo != "HKG" {
		return s
	}
	w := probeWebSocketEndpoint(ctx, ip, 443, ws)
	s.Handshakes = w.Successes
	s.AverageMS = float64(w.AvgDuration) / float64(time.Millisecond)
	if w.Successes != 3 {
		s.Outcome = "handshake"
		return s
	}
	// Yield to production fault checks, delayed retest, or scheduled L3 downloads,
	// and cooperatively abort + retry if a 403 fault check arrives mid-download.
	var enabled bool
	var msg string
	completedDownload := false
	for attempt := 0; attempt < 3; attempt++ {
		waitDeadline := time.Now().Add(35 * time.Second)
		for proxyIsBusyFor("hk-watch") && time.Now().Before(waitDeadline) {
			select {
			case <-ctx.Done():
				s.Outcome = "deferred_busy"
				return s
			case <-time.After(200 * time.Millisecond):
			}
		}
		if proxyIsBusyFor("hk-watch") {
			s.Outcome = "deferred_busy"
			return s
		}
		s.Outcome = "download"
		var preempted atomic.Bool
		dlCtx, stopPreempt := withFaultPreemption(ctx, &preempted)
		if preempted.Load() {
			stopPreempt()
			yieldForFaultPriority(ctx, 20*time.Second)
			continue
		}
		dlStart := time.Now()
		s.StartedAt = dlStart.Unix()
		release := acquireProxyLease("hk-watch", 70*time.Second)
		hkLedgerCtx := withProxyLedgerContext(dlCtx, proxyLedgerContext{
			Category:  "hk-watch",
			Preempted: &preempted,
		})
		_, msg, enabled = runProxySpeedTestWithMinimum(hkLedgerCtx, ip, 443, googleProxySpeedURL, 50)
		dlEnd := time.Now()
		stopPreempt()
		release()
		if preempted.Load() {
			proxySpeedProofs.Delete(s.Endpoint)
			yieldForFaultPriority(ctx, 20*time.Second)
			continue
		}
		s.FinishedAt = max(s.StartedAt, dlEnd.Unix())
		if !enabled {
			recordProxyTransferWindow("hk-watch", dlStart, dlEnd)
		}
		if proxyWindowOverlapped("hk-watch", dlStart, dlEnd) {
			proxySpeedProofs.Delete(s.Endpoint)
			s.Overlap = true
			s.Outcome = "overlap"
			return s
		}
		completedDownload = true
		break
	}
	if !completedDownload {
		s.Outcome = "deferred_busy"
		return s
	}
	if !enabled || msg != "" {
		return s
	}
	raw, ok := proxySpeedProofs.LoadAndDelete(s.Endpoint)
	if !ok {
		return s
	}
	proof := raw.(proxySpeedProof)
	proof.WSAttempts = 3
	proof.WSAverageMilliseconds = s.AverageMS
	s.Proof = &proof
	s.Outcome = "qualified"
	if !w.Healthy || s.AverageMS <= 0 {
		s.Outcome = "latency"
	}
	if proof.MinimumMbps <= 50 {
		s.Outcome = "download"
	}
	return s
}

func writeHKReport(dir string, r hkReport) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".sample-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = json.NewEncoder(f).Encode(r)
	if err == nil {
		err = f.Sync()
	}
	if ce := f.Close(); err == nil {
		err = ce
	}
	if err != nil {
		return err
	}
	name := time.Unix(r.Finished, 0).UTC().Format("20060102T150405Z") + ".json"
	if err = os.Rename(f.Name(), filepath.Join(dir, name)); err != nil {
		return err
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		at, parseErr := time.Parse("20060102T150405Z.json", e.Name())
		if parseErr == nil && at.Before(time.Unix(r.Finished, 0).Add(-14*24*time.Hour)) && e.Type().IsRegular() {
			_ = os.Remove(filepath.Join(dir, e.Name()))
		}
	}
	return nil
}

func runHKWatch() error {
	dir := proxySpeedDir()
	data, err := os.ReadFile(filepath.Join(dir, "cfdata-hk-watch.json"))
	if err != nil {
		return err
	}
	ips, err := hkList(data)
	if err != nil {
		return err
	}
	data, err = os.ReadFile(filepath.Join(dir, "cfdata-schedule.json"))
	var schedule scheduleConfig
	if err != nil || json.Unmarshal(data, &schedule) != nil || !schedule.Enabled || schedule.Mode != "nsb" || schedule.SpeedURL != googleProxySpeedURL {
		return fmt.Errorf("schedule unavailable")
	}
	ws, err := normalizeWSProbeConfig(schedule.WSProbe)
	if err != nil || !ws.Enabled || ws.Attempts != 3 || ws.MaxLatencyMS <= 0 || ws.MaxLatencyMS > 1200 {
		return fmt.Errorf("invalid WS settings")
	}
	if _, enabled, err := loadProxySpeedConfig(); err != nil || !enabled {
		return fmt.Errorf("proxy unavailable")
	}
	if !testing.Testing() || strings.TrimSpace(os.Getenv("CFDATA_LEASE_DIR")) != "" {
		_ = touchProxyLedgerWatermark([]string{"hk-watch"}, float64(time.Now().UnixMilli())/1000.0, 500*time.Millisecond)
		defer func() {
			_ = touchProxyLedgerWatermark([]string{"hk-watch"}, float64(time.Now().UnixMilli())/1000.0, 500*time.Millisecond)
		}()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	r := hkReport{Started: time.Now().Unix()}
	qualified := 0
	for _, ip := range ips {
		sample := observeHK(ctx, ip, ws)
		if sample.Outcome == "qualified" {
			qualified++
		}
		r.Samples = append(r.Samples, sample)
	}
	r.Finished = time.Now().Unix()
	if err := writeHKReport(filepath.Join(dir, "cfdata-hk-history"), r); err != nil {
		return err
	}
	fmt.Printf("HK watch: tested=%d qualified=%d\n", len(ips), qualified)
	return ctx.Err()
}
