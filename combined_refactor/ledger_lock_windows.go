//go:build windows

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"time"
)

func acquireOSFileLock(lockPath string, maxWait time.Duration) (func(), error) {
	if err := os.MkdirAll(filepath.Dir(lockPath), 0755); err != nil {
		return nil, err
	}
	if maxWait < 10*time.Millisecond {
		maxWait = 10 * time.Millisecond
	}
	deadline := time.Now().Add(maxWait)
	for {
		f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0644)
		if err == nil {
			_, _ = fmt.Fprintf(f, "%d\n", os.Getpid())
			_ = f.Close()
			return func() {
				_ = os.Remove(lockPath)
			}, nil
		}
		if !time.Now().Before(deadline) {
			return nil, errExclusiveLockTimeout
		}
		time.Sleep(5 * time.Millisecond)
	}
}
