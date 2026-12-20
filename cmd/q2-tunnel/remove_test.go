package main

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

// needSh skips the tests that run the watch's script, where there is no /bin/sh (Windows).
func needSh(t *testing.T) {
	t.Helper()
	if _, err := os.Stat("/bin/sh"); err != nil || runtime.GOOS == "windows" {
		t.Skip("no /bin/sh")
	}
}

// removeFixture is a card (mounted per mounts) with the app's folder on it, and a config in keys.
func removeFixture(t *testing.T, mounted bool) (dir, keys, mounts string) {
	t.Helper()
	root := t.TempDir()
	card := filepath.Join(root, "mmc")
	dir = filepath.Join(card, ".tunnel")
	keys = filepath.Join(root, "data", "apps", "tunnel")
	for _, d := range []string{dir, keys} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(keys, "tunnel.conf"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	mounts = filepath.Join(root, "mounts")
	line := "/dev/root / ext4 rw 0 0\n"
	if mounted {
		line += "/dev/mmcblk0p1 " + card + " exfat rw 0 0\n"
	}
	if err := os.WriteFile(mounts, []byte(line), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir, keys, mounts
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

func TestRemoveTakesTheConfigToo(t *testing.T) {
	needSh(t)
	dir, keys, mounts := removeFixture(t, true)
	cmd := watchRemove(dir, keys, mounts, 40, "0.05")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond) // the App Store deletes the folder after the app has stopped
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	if exists(keys) {
		t.Fatal("config left behind after Remove")
	}
}

func TestAStopKeepsTheConfig(t *testing.T) {
	needSh(t)
	dir, keys, mounts := removeFixture(t, true)
	if err := watchRemove(dir, keys, mounts, 3, "0.05").Run(); err != nil {
		t.Fatal(err)
	}
	if !exists(filepath.Join(keys, "tunnel.conf")) {
		t.Fatal("config deleted on an ordinary stop")
	}
}

func TestACardTakenOutKeepsTheConfig(t *testing.T) {
	needSh(t)
	dir, keys, mounts := removeFixture(t, false)
	if err := os.RemoveAll(dir); err != nil { // the folder is gone with the card, not removed
		t.Fatal(err)
	}
	if err := watchRemove(dir, keys, mounts, 3, "0.05").Run(); err != nil {
		t.Fatal(err)
	}
	if !exists(filepath.Join(keys, "tunnel.conf")) {
		t.Fatal("config deleted with the card out")
	}
}

// moveApp moves the app's folder between .tunnel and .q2/apps/tunnel on its card, as Q2 Pod (2.0.6 on)
// does, and returns where it is now.
func moveApp(t *testing.T, dir string) string {
	t.Helper()
	card := filepath.Dir(dir)
	to := filepath.Join(card, ".q2", "apps", "tunnel")
	if filepath.Base(dir) == "tunnel" {
		card = filepath.Dir(filepath.Dir(card))
		to = filepath.Join(card, ".tunnel")
	}
	if err := os.MkdirAll(filepath.Dir(to), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(dir, to); err != nil {
		t.Fatal(err)
	}
	return to
}

// An update that moves the folder, into .q2/apps or back, is no Remove: the config stays.
func TestAMoveKeepsTheConfig(t *testing.T) {
	needSh(t)
	dir, keys, mounts := removeFixture(t, true)
	for range 2 {
		cmd := watchRemove(dir, keys, mounts, 8, "0.05")
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		time.Sleep(150 * time.Millisecond)
		dir = moveApp(t, dir)
		if err := cmd.Wait(); err != nil {
			t.Fatal(err)
		}
		if !exists(filepath.Join(keys, "tunnel.conf")) {
			t.Fatalf("config deleted as the folder moved to %s", dir)
		}
	}
}

// Remove takes the config with a moved folder too, also when the folder moved during the watch.
func TestRemovingAMovedAppTakesTheConfig(t *testing.T) {
	needSh(t)
	dir, keys, mounts := removeFixture(t, true)
	dir = moveApp(t, dir)
	cmd := watchRemove(dir, keys, mounts, 40, "0.05")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(150 * time.Millisecond)
	dir = moveApp(t, dir)
	time.Sleep(150 * time.Millisecond)
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	if exists(keys) {
		t.Fatal("config left behind after removing a moved app")
	}
}

func TestNoWatchOnAShallowPath(t *testing.T) {
	for _, keys := range []string{"", "/", "/mnt", "/mnt/data", "relative/apps/tunnel"} {
		if watchRemove("/mnt/mmc/.tunnel", keys, "/proc/mounts", 1, "1") != nil {
			t.Errorf("watch for keys %q", keys)
		}
	}
	if watchRemove("/", "/mnt/data/apps/tunnel", "/proc/mounts", 1, "1") != nil {
		t.Error("watch for an app folder that is the root")
	}
}

// A card pulled during the watch: the folder can't be read, but /proc/mounts still lists the
// card until it's unmounted. That is no Remove, so the config stays.
func TestAPulledCardKeepsTheConfig(t *testing.T) {
	needSh(t)
	dir, keys, mounts := removeFixture(t, true)
	card := filepath.Dir(dir)
	if err := os.Chmod(card, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(card, 0o755) })
	if err := watchRemove(dir, keys, mounts, 3, "0.05").Run(); err != nil {
		t.Fatal(err)
	}
	if !exists(filepath.Join(keys, "tunnel.conf")) {
		t.Fatal("config deleted with the card pulled (unreadable, still listed in mounts)")
	}
}
