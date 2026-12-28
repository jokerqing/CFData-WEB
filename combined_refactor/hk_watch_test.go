package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestHKWatchList(t *testing.T) {
	for _, bad := range []string{"null", "[]", `["127.0.0.1"]`, `["10.0.0.1"]`, `["::1"]`, `["192.0.2.1","192.0.2.1"]`, `["192.0.2.1:443"]`, `["192.0.2.1","192.0.2.2","192.0.2.3","192.0.2.4","192.0.2.5","192.0.2.6","192.0.2.7"]`} {
		if _, err := hkList([]byte(bad)); err == nil {
			t.Fatal("accepted invalid watch list")
		}
	}
	if ips, err := hkList([]byte(`["192.0.2.1"]`)); err != nil || len(ips) != 1 {
		t.Fatal(err)
	}
}

func TestHKPrivateHistory(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().Unix()
	for _, at := range []int64{now - 15*86400, now - 86400, now} {
		if err := writeHKReport(dir, hkReport{Started: at - 5, Finished: at}); err != nil {
			t.Fatal(err)
		}
	}
	files, _ := filepath.Glob(filepath.Join(dir, "*.json"))
	if len(files) != 2 {
		t.Fatal("history retention")
	}
	content, err := os.ReadFile(files[1])
	var report hkReport
	if err != nil || json.Unmarshal(content, &report) != nil || report.Finished != now {
		t.Fatal("missing report")
	}
}
