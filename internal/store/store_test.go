package store

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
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

// Internal storage refusing it (a file where its folder should be, as a read-only /mnt/data): kept in
// the app's folder on the card, which the page then warns of.
func TestImportFallsBackToCard(t *testing.T) {
	s, path := card(t, "wg0.conf", good)
	os.MkdirAll(filepath.Dir(s.Keys), 0o755)
	os.WriteFile(s.Keys, []byte("not a folder"), 0o644)
	_, w, err := s.Import(path)
	if err != nil || w != Card {
		t.Fatalf("%v %v", w, err)
	}
	if _, w, err := s.Load(); w != Card || err != nil {
		t.Fatalf("load: %v %v", w, err)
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
