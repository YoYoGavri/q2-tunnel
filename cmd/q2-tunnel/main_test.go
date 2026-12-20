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

// The card keeps the log's last 64 KiB in whole lines, the older copy's too when the log is short, and
// nothing at all once the app's folder is going (no q2app: a Remove).
func TestKeepLog(t *testing.T) {
	tmp, dir := t.TempDir(), t.TempDir()
	logPath := filepath.Join(tmp, "q2-tunnel.log")
	os.WriteFile(logPath+".1", []byte("old line\n"), 0o600)
	os.WriteFile(logPath, []byte("new line\n"), 0o600)
	if err := keepLog(logPath, dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, keptLog)); err == nil {
		t.Fatal("kept in a folder without q2app")
	}
	os.WriteFile(filepath.Join(dir, "q2app"), []byte("name=Home Tunnel\n"), 0o644)
	if err := keepLog(logPath, dir); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, keptLog)); string(b) != "old line\nnew line\n" {
		t.Fatalf("%q", b)
	}
	long := strings.Repeat("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde\n", 2*keptSize/64)
	os.WriteFile(logPath, []byte(long+"last\n"), 0o600)
	if err := keepLog(logPath, dir); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, keptLog))
	if len(b) > keptSize || !strings.HasSuffix(string(b), "\nlast\n") || !strings.HasPrefix(string(b), "0123") || strings.Contains(string(b), "old line") {
		t.Fatalf("%d bytes, starts %q", len(b), b[:10])
	}
}

// A failed run's note joins the card's log.txt, its last 256 KiB kept, and goes; not into a folder whose
// app is being removed.
func TestNoteCrash(t *testing.T) {
	note, dir := filepath.Join(t.TempDir(), "crash"), t.TempDir()
	os.WriteFile(note, []byte("panic: boom\nexit 2\n"), 0o600)
	if err := noteCrash(note, dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, cardLog)); err == nil {
		t.Fatal("written into a folder without q2app")
	}
	os.WriteFile(filepath.Join(dir, "q2app"), []byte("name=Home Tunnel\n"), 0o644)
	os.WriteFile(filepath.Join(dir, cardLog), []byte(strings.Repeat("old line\n", cardLogSize/9)), 0o644)
	os.WriteFile(note, []byte("panic: boom\nexit 2\n"), 0o600)
	if err := noteCrash(note, dir); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, cardLog))
	if len(b) > cardLogSize || !strings.HasSuffix(string(b), "old line\npanic: boom\nexit 2\n") || !strings.HasPrefix(string(b), "old line") {
		t.Fatalf("%d bytes, ends %q", len(b), b[len(b)-30:])
	}
	if _, err := os.Stat(note); err == nil {
		t.Fatal("the note stayed")
	}
}

// The card's copy of the log hides public addresses (the home's own, its tunnel server's); home network,
// Wi-Fi and tunnel addresses stay, to tell what happened.
func TestRedact(t *testing.T) {
	in := "away (Q2 172.20.10.3, router 172.20.10.1) · sent 296 B, server 198.51.100.7:51820, home DNS 192.168.1.20:53, tunnel 10.8.0.2, cgnat 100.64.1.2, v q2-v0.5"
	want := "away (Q2 172.20.10.3, router 172.20.10.1) · sent 296 B, server (public address):51820, home DNS 192.168.1.20:53, tunnel 10.8.0.2, cgnat 100.64.1.2, v q2-v0.5"
	if got := string(redact([]byte(in))); got != want {
		t.Fatalf("%q", got)
	}
}
