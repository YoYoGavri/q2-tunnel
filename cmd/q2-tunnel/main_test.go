package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestVersion(t *testing.T) {
	var out bytes.Buffer
	if code := run([]string{"-version"}, &out, &out); code != 0 || strings.TrimSpace(out.String()) != version {
		t.Fatalf("code %d, %q", code, out.String())
	}
	if code := run([]string{"-nonsense"}, &out, &out); code != 2 {
		t.Fatalf("bad flag: code %d", code)
	}
}

func TestTuneMemory(t *testing.T) {
	var gc int
	var limit int64
	tuneMemory(func(string) string { return "" }, func(n int) int { gc = n; return 0 }, func(n int64) int64 { limit = n; return 0 })
	if gc != 50 || limit != 12<<20 {
		t.Fatalf("gc %d limit %d", gc, limit)
	}
	gc, limit = 0, 0
	tuneMemory(func(string) string { return "set" }, func(n int) int { gc = n; return 0 }, func(n int64) int64 { limit = n; return 0 })
	if gc != 0 || limit != 0 {
		t.Fatal("the environment's values overridden")
	}
}

func TestCappedLog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "q2-tunnel.log")
	logf := cappedLog(path, 100)
	for i := 0; i < 20; i++ {
		logf("line %d with some words", i)
	}
	b, _ := os.ReadFile(path)
	old, _ := os.ReadFile(path + ".1")
	if len(b) > 200 || len(old) == 0 || !strings.Contains(string(b), "line 19") {
		t.Fatalf("log %d bytes, old %d", len(b), len(old))
	}
}
