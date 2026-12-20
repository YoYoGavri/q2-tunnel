package safefile

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// link makes a symbolic link, or skips the test where the system won't (Windows without the right).
func link(t *testing.T, target, at string) {
	t.Helper()
	if err := os.Symlink(target, at); err != nil {
		t.Skipf("no symbolic links here: %v", err)
	}
}

// A link left at the path is replaced, never written through: the file it points to stays as it was.
func TestWriteFileReplacesALink(t *testing.T) {
	dir := t.TempDir()
	victim := filepath.Join(dir, "victim")
	os.WriteFile(victim, []byte("precious\n"), 0o644)
	path := filepath.Join(dir, "state")
	link(t, victim, path)
	if err := WriteFile(path, []byte("bar=on\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(victim); string(b) != "precious\n" {
		t.Fatalf("written through the link: %q", b)
	}
	if fi, err := os.Lstat(path); err != nil || !fi.Mode().IsRegular() {
		t.Fatalf("%v %v", fi, err)
	}
	if b, _ := os.ReadFile(path); string(b) != "bar=on\n" {
		t.Fatalf("%q", b)
	}
	if left, _ := filepath.Glob(path + ".tmp-*"); len(left) != 0 {
		t.Fatalf("left %v", left)
	}
}

// A folder that is a link to another isn't written into.
func TestWriteFileRefusesALinkedFolder(t *testing.T) {
	dir := t.TempDir()
	elsewhere := filepath.Join(dir, "elsewhere")
	os.Mkdir(elsewhere, 0o755)
	link(t, elsewhere, filepath.Join(dir, "userdata"))
	if err := WriteFile(filepath.Join(dir, "userdata", "settings.json"), []byte("{}"), 0o644); !errors.Is(err, ErrNotOurs) {
		t.Fatalf("%v", err)
	}
	if _, err := os.Stat(filepath.Join(elsewhere, "settings.json")); err == nil {
		t.Fatal("written into the linked folder")
	}
}

// Appending never goes through a link: the link goes and the log is made again.
func TestAppendReplacesALink(t *testing.T) {
	dir := t.TempDir()
	victim := filepath.Join(dir, "passwd")
	os.WriteFile(victim, []byte("root:x:0:0\n"), 0o644)
	path := filepath.Join(dir, "q2-tunnel.log")
	link(t, victim, path)
	if err := Append(path, []byte("one\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Append(path, []byte("two\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(victim); string(b) != "root:x:0:0\n" {
		t.Fatalf("appended through the link: %q", b)
	}
	if b, _ := os.ReadFile(path); string(b) != "one\ntwo\n" {
		t.Fatalf("%q", b)
	}
}

func TestRead(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "settings.json")
	os.WriteFile(path, []byte("{}"), 0o644)
	if b, err := Read(path, 10); err != nil || string(b) != "{}" {
		t.Fatalf("%q %v", b, err)
	}
	if _, err := Read(path, 1); !errors.Is(err, ErrTooBig) || !strings.Contains(err.Error(), "settings.json") {
		t.Fatalf("too big: %v", err)
	}
	if _, err := Read(filepath.Join(dir, "missing"), 10); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing: %v", err)
	}
	if _, err := Read(dir, 10); !errors.Is(err, ErrNotOurs) {
		t.Fatalf("a folder: %v", err)
	}
	link(t, path, filepath.Join(dir, "linked.json"))
	if _, err := Read(filepath.Join(dir, "linked.json"), 10); !errors.Is(err, ErrNotOurs) {
		t.Fatalf("a link: %v", err)
	}
}

// A file read back from /tmp must be this user's and no one else's to write.
func TestReadOwn(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no owner or modes to check on Windows")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "q2-tunnel.arp")
	os.WriteFile(path, []byte("arp_ignore=0\n"), 0o600)
	if b, err := ReadOwn(path, 100); err != nil || string(b) != "arp_ignore=0\n" {
		t.Fatalf("%q %v", b, err)
	}
	os.Chmod(path, 0o666)
	if _, err := ReadOwn(path, 100); !errors.Is(err, ErrNotOurs) {
		t.Fatalf("anyone's to write: %v", err)
	}
}

// Overwriting in place takes a plain file, never a link.
func TestOpenExisting(t *testing.T) {
	dir := t.TempDir()
	victim := filepath.Join(dir, "victim")
	os.WriteFile(victim, []byte("precious"), 0o644)
	link(t, victim, filepath.Join(dir, "tunnel.conf"))
	if _, err := OpenExisting(filepath.Join(dir, "tunnel.conf")); !errors.Is(err, ErrNotOurs) {
		t.Fatalf("%v", err)
	}
	f, err := OpenExisting(victim)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
}

// Rewrite writes in place through a link of this user's own (as /etc/resolv.conf is to /tmp/resolv.conf),
// and makes the file at the end when it isn't there yet.
func TestRewriteThroughOwnLink(t *testing.T) {
	dir := t.TempDir()
	end := filepath.Join(dir, "tmp-resolv.conf")
	path := filepath.Join(dir, "resolv.conf")
	link(t, end, path)
	if err := Rewrite(path, []byte("nameserver 127.0.0.1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	before, _ := os.Stat(end)
	if err := Rewrite(path, []byte("nameserver 203.0.113.53\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	after, _ := os.Stat(end)
	if b, _ := os.ReadFile(end); string(b) != "nameserver 203.0.113.53\n" || !os.SameFile(before, after) {
		t.Fatalf("%q, same file %v", b, os.SameFile(before, after))
	}
	if runtime.GOOS != "windows" {
		os.Chmod(end, 0o666)
		if err := Rewrite(path, []byte("x"), 0o644); !errors.Is(err, ErrNotOurs) {
			t.Fatalf("anyone's to write: %v", err)
		}
	}
}
