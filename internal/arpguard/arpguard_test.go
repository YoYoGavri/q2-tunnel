package arpguard

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func proc(t *testing.T, ignore, announce string) (*Guard, func(string) string) {
	t.Helper()
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "arp_ignore"), []byte(ignore+"\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "arp_announce"), []byte(announce+"\n"), 0o644)
	read := func(k string) string {
		b, _ := os.ReadFile(filepath.Join(dir, k))
		return strings.TrimSpace(string(b))
	}
	return &Guard{Dir: dir, Save: filepath.Join(dir, "saved")}, read
}

func TestOnAndOff(t *testing.T) {
	g, read := proc(t, "0", "0")
	if err := g.Set(true); err != nil {
		t.Fatal(err)
	}
	if read("arp_ignore") != "1" || read("arp_announce") != "2" {
		t.Fatalf("on: %s %s", read("arp_ignore"), read("arp_announce"))
	}
	if err := g.Set(false); err != nil {
		t.Fatal(err)
	}
	if read("arp_ignore") != "0" || read("arp_announce") != "0" {
		t.Fatalf("off: %s %s", read("arp_ignore"), read("arp_announce"))
	}
	if _, err := os.Stat(g.Save); err == nil {
		t.Fatal("the saved values outlived the guard")
	}
}

// A system already stricter is left as it is, and given back as it was.
func TestStricterKept(t *testing.T) {
	g, read := proc(t, "2", "1")
	g.Set(true)
	if read("arp_ignore") != "2" || read("arp_announce") != "2" {
		t.Fatalf("on: %s %s", read("arp_ignore"), read("arp_announce"))
	}
	g.Set(false)
	if read("arp_ignore") != "2" || read("arp_announce") != "1" {
		t.Fatalf("off: %s %s", read("arp_ignore"), read("arp_announce"))
	}
}

// A run killed while the guard was on: the next start puts the first values back, not the guard's.
func TestKilledRunRecovered(t *testing.T) {
	g, read := proc(t, "0", "0")
	g.Set(true)
	again := &Guard{Dir: g.Dir, Save: g.Save} // the next run
	again.Set(true)                           // it keeps the first run's saved values
	if err := again.Recover(); err != nil {
		t.Fatal(err)
	}
	if read("arp_ignore") != "0" || read("arp_announce") != "0" {
		t.Fatalf("recovered: %s %s", read("arp_ignore"), read("arp_announce"))
	}
}

// A run that left the guard on (it stopped away from home, its addresses kept on lo) is put back by the
// next run's first Off, though that run never turned it on.
func TestOffPutsBackAnEarlierRunsValues(t *testing.T) {
	g, read := proc(t, "0", "0")
	g.Set(true)
	next := &Guard{Dir: g.Dir, Save: g.Save}
	if err := next.Set(false); err != nil {
		t.Fatal(err)
	}
	if read("arp_ignore") != "0" || read("arp_announce") != "0" {
		t.Fatalf("%s %s", read("arp_ignore"), read("arp_announce"))
	}
}

// Values a file in /tmp says to put back are taken only when they are the ones a Q2 has before a guard:
// arp_ignore 8 would cut it off its Wi-Fi, and is left as the guard set it.
func TestRecoverPutsBackOnlyUsualValues(t *testing.T) {
	g, read := proc(t, "1", "2")
	os.WriteFile(g.Save, []byte("arp_ignore=8\narp_announce=1\narp_filter=1\narp_ignore=02\n"), 0o600)
	if err := g.Recover(); err != nil {
		t.Fatal(err)
	}
	if read("arp_ignore") != "1" || read("arp_announce") != "1" {
		t.Fatalf("%s %s", read("arp_ignore"), read("arp_announce"))
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(g.Save), "arp_filter")); err == nil {
		t.Fatal("a setting it doesn't keep was written")
	}
}

// A saved file that isn't the guard's own (a link, one anyone may write) isn't gone by, and goes.
func TestRecoverRefusesAFileNotItsOwn(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no owner, modes or links to check here")
	}
	g, read := proc(t, "1", "2")
	os.WriteFile(g.Save, []byte("arp_ignore=0\narp_announce=0\n"), 0o666)
	os.Chmod(g.Save, 0o666)
	g.Recover()
	if read("arp_ignore") != "1" || read("arp_announce") != "2" {
		t.Fatalf("another's file gone by: %s %s", read("arp_ignore"), read("arp_announce"))
	}
	if _, err := os.Lstat(g.Save); err == nil {
		t.Fatal("left")
	}
	planted := filepath.Join(t.TempDir(), "planted")
	os.WriteFile(planted, []byte("arp_ignore=0\n"), 0o600)
	os.Symlink(planted, g.Save)
	g.Recover()
	if read("arp_ignore") != "1" {
		t.Fatal("gone by through a link")
	}
}
