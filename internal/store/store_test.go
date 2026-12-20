package store

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"q2-tunnel/internal/vault"
)

const good = "[Interface]\nPrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\nAddress = 10.8.0.2/24\n" +
	"[Peer]\nPublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=\nEndpoint = home.example.org:51820\nAllowedIPs = 10.8.0.1/32\n"

// card is a card with the app's folder on it and a config in its top folder.
func card(t *testing.T, name, text string) (Store, string) {
	t.Helper()
	root := t.TempDir()
	app := filepath.Join(root, ".tunnel")
	os.MkdirAll(app, 0o755)
	path := filepath.Join(root, name)
	os.WriteFile(path, []byte(text), 0o644)
	return Store{Keys: filepath.Join(t.TempDir(), "apps", "tunnel"), Card: app}, path
}

func TestImportToInternal(t *testing.T) {
	s, path := card(t, "peer1.conf", good)
	c, w, err := s.Import(path)
	if err != nil || w != Internal || c.Peers[0].Endpoint != "home.example.org:51820" {
		t.Fatalf("%v %v %v", c, w, err)
	}
	if _, err := os.Stat(path); err == nil {
		t.Fatal("the card's copy, with its private key, is still there")
	}
	if _, err := os.Stat(filepath.Join(s.Card, "userdata", Name)); err == nil {
		t.Fatal("kept on the card too")
	}
	c, w, err = s.Load()
	if err != nil || w != Internal || c == nil {
		t.Fatalf("load: %v %v %v", c, w, err)
	}
	if err := s.Forget(); err != nil {
		t.Fatal(err)
	}
	if c, w, _ := s.Load(); c != nil || w != Nowhere {
		t.Fatalf("forgotten: %v %v", c, w)
	}
}

// blockInternal puts a file where internal storage's folder should be, as a broken /mnt/data: writes
// fail, and on Linux reads fail with ENOTDIR.
func blockInternal(t *testing.T, s Store) {
	t.Helper()
	os.MkdirAll(filepath.Dir(s.Keys), 0o755)
	os.WriteFile(s.Keys, []byte("not a folder"), 0o644)
}

// Internal storage refusing it and no Vault: the config stays on the card where it was, and the page
// asks; with the user's yes it's kept in the app's folder on the card, and loads from there after a
// restart (issue #1: the load read ENOTDIR on Linux as an error).
func TestImportFallsBackToCard(t *testing.T) {
	s, path := card(t, "wg0.conf", good)
	blockInternal(t, s)
	_, w, err := s.Import(path)
	var plain *PlainText
	if !errors.As(err, &plain) || plain.Why != "Vault isn't installed" || w != Nowhere {
		t.Fatalf("%v %v", w, err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal("the user hasn't agreed, yet the file was taken")
	}
	if _, w, err := s.ImportOnCard(path); err != nil || w != Card {
		t.Fatalf("%v %v", w, err)
	}
	if c, w, err := s.Load(); w != Card || err != nil || c == nil {
		t.Fatalf("load: %v %v", w, err)
	}
}

// Q2 Pod (2.0.6 on) moves the app's folder into .q2/apps whole: a config kept on the card goes with it
// and loads from there.
func TestACardConfigMovesWithTheFolder(t *testing.T) {
	s, path := card(t, "wg0.conf", good)
	blockInternal(t, s)
	if _, w, err := s.ImportOnCard(path); err != nil || w != Card {
		t.Fatalf("%v %v", w, err)
	}
	moved := filepath.Join(filepath.Dir(s.Card), ".q2", "apps", "tunnel")
	os.MkdirAll(filepath.Dir(moved), 0o755)
	if err := os.Rename(s.Card, moved); err != nil {
		t.Fatal(err)
	}
	s.Card = moved
	if c, w, err := s.Load(); err != nil || w != Card || c == nil {
		t.Fatalf("after the move: %v %v", w, err)
	}
}

// ENOTDIR, Linux's error for a file where a folder on the path should be, means "not there"; any other
// read error is reported.
func TestLoadReadErrors(t *testing.T) {
	s, path := card(t, "wg0.conf", good)
	blockInternal(t, s)
	s.ImportOnCard(path)
	defer func(f func(string) ([]byte, error)) { readFile = f }(readFile)
	readFile = func(p string) ([]byte, error) {
		if p == s.internal() {
			return nil, &fs.PathError{Op: "open", Path: p, Err: syscall.ENOTDIR}
		}
		return os.ReadFile(p)
	}
	if c, w, err := s.Load(); err != nil || w != Card || c == nil {
		t.Fatalf("ENOTDIR: %v %v", w, err)
	}
	readFile = func(p string) ([]byte, error) {
		if p == s.internal() {
			return nil, &fs.PathError{Op: "open", Path: p, Err: fs.ErrPermission}
		}
		return os.ReadFile(p)
	}
	if _, w, err := s.Load(); !errors.Is(err, fs.ErrPermission) || w != Internal {
		t.Fatalf("another error passed over: %v %v", w, err)
	}
}

// fakeVault is Q2 Vault for the tests: err answers every call, got (when set) is what Get gives back
// instead of what was put, slow makes each call wait.
type fakeVault struct {
	missing bool
	sealed  []byte
	err     error
	got     []byte
	slow    time.Duration
	deletes int
}

func (f *fakeVault) Installed() bool { return !f.missing }
func (f *fakeVault) Get() ([]byte, error) {
	time.Sleep(f.slow)
	switch {
	case f.err != nil:
		return nil, f.err
	case f.got != nil:
		return f.got, nil
	case f.sealed == nil:
		return nil, vault.ErrNone
	}
	return f.sealed, nil
}
func (f *fakeVault) Put(b []byte) error {
	time.Sleep(f.slow)
	if f.err != nil {
		return f.err
	}
	f.sealed = append([]byte(nil), b...)
	return nil
}
func (f *fakeVault) Delete() error {
	if f.err != nil {
		return f.err
	}
	f.sealed = nil
	f.deletes++
	return nil
}

// Internal storage refusing it, Vault seals it: checked by reading it back, the card holding only Vault's
// mark, the imported file scrubbed and gone. It loads from Vault after a restart.
func TestImportSealsInVault(t *testing.T) {
	s, path := card(t, "wg0.conf", good)
	blockInternal(t, s)
	v := &fakeVault{}
	s.Vault = v
	c, w, err := s.Import(path)
	if err != nil || w != Vault || c == nil || string(v.sealed) != good {
		t.Fatalf("%v %v sealed %q", w, err, v.sealed)
	}
	if _, err := os.Stat(path); err == nil {
		t.Fatal("the imported file is still on the card")
	}
	if _, err := os.Stat(s.onCard()); err == nil {
		t.Fatal("a plain copy on the card too")
	}
	if b, _ := os.ReadFile(s.sealedMark()); string(b) != markSealed {
		t.Fatalf("mark %q", b)
	}
	if c, w, err := s.Load(); err != nil || w != Vault || c == nil {
		t.Fatalf("load: %v %v", w, err)
	}
}

// Vault not taking it, or giving back something else: nothing is taken as sealed, the file stays, and the
// page asks before keeping it in plain text, saying why.
func TestSealFails(t *testing.T) {
	defer func(w time.Duration) { sealWait = w }(sealWait)
	sealWait = 50 * time.Millisecond
	for want, v := range map[string]*fakeVault{
		"Vault isn't installed":                             {missing: true},
		"Vault isn't running":                               {err: vault.ErrNoVault},
		"Vault didn't answer":                               {slow: 200 * time.Millisecond},
		"what answers as Vault isn't it":                    {err: vault.ErrNotVault},
		"Vault didn't take it: it gave back something else": {got: []byte("[Interface]\n")},
	} {
		s, path := card(t, "wg0.conf", good)
		blockInternal(t, s)
		s.Vault = v
		_, w, err := s.Import(path)
		var plain *PlainText
		if !errors.As(err, &plain) || plain.Why != want || w != Nowhere {
			t.Fatalf("%s: %v %v", want, w, err)
		}
		if _, err := os.Stat(path); err != nil || s.mark() != "" {
			t.Fatalf("%s: file gone %v, mark %q", want, err, s.mark())
		}
	}
	s, path := card(t, "big.conf", good+"# "+strings.Repeat("x", vaultMax)+"\n")
	blockInternal(t, s)
	s.Vault = &fakeVault{}
	if _, _, err := s.Import(path); err == nil || !strings.Contains(err.Error(), "too big for Vault") {
		t.Fatalf("%v", err)
	}
}

// A config sealed in Vault, Vault not answering yet: ErrWaiting, at once; erased in Vault: gone, said so.
func TestLoadFromVault(t *testing.T) {
	defer func(w time.Duration) { loadWait = w }(loadWait)
	loadWait = 50 * time.Millisecond
	s, path := card(t, "wg0.conf", good)
	blockInternal(t, s)
	v := &fakeVault{}
	s.Vault = v
	s.Import(path)
	v.err = vault.ErrNoVault
	if _, w, err := s.Load(); !errors.Is(err, ErrWaiting) || w != Vault {
		t.Fatalf("closed: %v %v", w, err)
	}
	v.err, v.slow = nil, 200*time.Millisecond
	began := time.Now()
	if _, _, err := s.Load(); !errors.Is(err, ErrWaiting) || time.Since(began) > 150*time.Millisecond {
		t.Fatalf("starting: %v after %v", err, time.Since(began))
	}
	v.slow, v.sealed = 0, nil
	if c, w, err := s.Load(); c != nil || w != Nowhere || err == nil || s.mark() != "" {
		t.Fatalf("erased: %v %v %v", c, w, err)
	}
}

// Forget Config deletes Vault's copy too; with Vault away it's pending, and Settle finishes it.
func TestForgetVault(t *testing.T) {
	s, path := card(t, "wg0.conf", good)
	blockInternal(t, s)
	v := &fakeVault{}
	s.Vault = v
	s.Import(path)
	if err := s.Forget(); err != nil || !s.Pending() {
		t.Fatalf("%v pending %v", err, s.Pending())
	}
	if c, w, _ := s.Load(); c != nil || w != Nowhere {
		t.Fatalf("forgotten, yet loaded: %v", w)
	}
	v.err = vault.ErrNoVault
	if err := s.Settle(); err == nil || !s.Pending() || v.sealed == nil {
		t.Fatal("settled with Vault away")
	}
	v.err = nil
	if err := s.Settle(); err != nil || s.Pending() || v.sealed != nil || v.deletes != 1 {
		t.Fatalf("%v pending %v sealed %q", err, s.Pending(), v.sealed)
	}
}

// A plain copy an earlier version kept on the card moves to internal storage when it takes it, else into
// Vault; with neither, it stays (and the page warns). Sealed in Vault, it moves back to internal storage
// once that takes it, Vault's copy left to Settle.
func TestLoadMovesItSomewhereSafer(t *testing.T) {
	s, _ := card(t, "x.conf", good)
	os.MkdirAll(filepath.Join(s.Card, "userdata"), 0o755)
	os.WriteFile(s.onCard(), []byte(good), 0o600)
	if c, w, err := s.Load(); err != nil || w != Internal || c == nil || fileExists(s.onCard()) {
		t.Fatalf("to internal: %v %v, card copy %v", w, err, fileExists(s.onCard()))
	}

	s, _ = card(t, "x.conf", good)
	blockInternal(t, s)
	os.MkdirAll(filepath.Join(s.Card, "userdata"), 0o755)
	os.WriteFile(s.onCard(), []byte(good), 0o600)
	if _, w, _ := s.Load(); w != Card || !fileExists(s.onCard()) {
		t.Fatalf("no Vault: %v", w)
	}
	v := &fakeVault{}
	s.Vault = v
	if _, w, err := s.Load(); err != nil || w != Vault || fileExists(s.onCard()) || string(v.sealed) != good {
		t.Fatalf("to Vault: %v %v", w, err)
	}
	os.Remove(s.Keys) // internal storage mended
	if _, w, err := s.Load(); err != nil || w != Internal || !s.Pending() {
		t.Fatalf("back to internal: %v %v pending %v", w, err, s.Pending())
	}
}

// Not a tunnel config: left on the card for the user to fix, the reason given, nothing kept.
func TestImportBadLeavesIt(t *testing.T) {
	s, path := card(t, "notes.conf", "[Interface]\nPrivateKey = nope\n")
	if _, _, err := s.Import(path); err == nil || !strings.Contains(err.Error(), "line 2") {
		t.Fatalf("err %v", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal("a file that isn't a config was deleted")
	}
	if c, w, _ := s.Load(); c != nil || w != Nowhere {
		t.Fatalf("kept %v %v", c, w)
	}
}

func TestCandidates(t *testing.T) {
	root := t.TempDir()
	for _, n := range []string{"wg0.conf", "Phone.CONF", "._wg0.conf", ".hidden.conf", "music.flac", "a.conf.txt"} {
		os.WriteFile(filepath.Join(root, n), []byte(good), 0o644)
	}
	os.Mkdir(filepath.Join(root, "dir.conf"), 0o755)
	if got := Candidates(root); !reflect.DeepEqual(got, []string{"Phone.CONF", "wg0.conf"}) {
		t.Fatalf("%q", got)
	}
}

// A deleted file's bytes stay on the card: the private key is overwritten before it goes.
func TestScrub(t *testing.T) {
	path := filepath.Join(t.TempDir(), "peer1.conf")
	os.WriteFile(path, []byte(good), 0o644)
	scrub(path)
	b, _ := os.ReadFile(path)
	if len(b) != len(good) || strings.Contains(string(b), "PrivateKey") || strings.Trim(string(b), "\x00") != "" {
		t.Fatalf("after scrub: %q", b)
	}
	scrub(filepath.Join(t.TempDir(), "missing.conf")) // nothing to do, no error
}

// A .conf that is a link (a card that holds them: NTFS) is refused, and nothing it points to is zeroed;
// a kept config that is a link is never zeroed through it either.
func TestLinksRefused(t *testing.T) {
	s, _ := card(t, "x.conf", good)
	elsewhere := filepath.Join(t.TempDir(), "secret.conf")
	os.WriteFile(elsewhere, []byte(good), 0o600)
	path := filepath.Join(filepath.Dir(s.Card), "linked.conf")
	if err := os.Symlink(elsewhere, path); err != nil {
		t.Skipf("no symbolic links here: %v", err)
	}
	if _, _, err := s.Import(path); err == nil || !strings.Contains(err.Error(), "not a plain file") {
		t.Fatalf("%v", err)
	}
	os.MkdirAll(filepath.Join(s.Card, "userdata"), 0o755)
	os.Symlink(elsewhere, s.onCard())
	s.Forget()
	if b, _ := os.ReadFile(elsewhere); string(b) != good {
		t.Fatalf("zeroed through a link: %q", b)
	}
}
