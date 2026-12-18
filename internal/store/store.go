// Package store keeps the tunnel config, whose private key lets anyone in as this Q2, in the Q2's internal
// storage (/mnt/data/apps/tunnel, root only), off the SD card that a computer or another app can read. It
// is brought in from a .conf file the user copies to the card's top folder, which is deleted once kept.
// If internal storage can't take it, it stays in the app's folder on the card, and the page says so.
package store

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"q2-tunnel/internal/conf"
)

// Name is the kept file's name, in internal storage or the card's fallback (userdata/).
const Name = "tunnel.conf"

// MaxCandidates is how many .conf files the Set Up page lists.
const MaxCandidates = 20

// Where says where the config is kept.
type Where int

const (
	Nowhere  Where = iota
	Internal       // the Q2's internal storage
	Card           // the app's folder on the SD card: internal storage didn't take it
)

// Store is the two places. Keys is the internal storage folder; Card the app's card folder.
type Store struct{ Keys, Card string }

func (s Store) internal() string { return filepath.Join(s.Keys, Name) }
func (s Store) onCard() string   { return filepath.Join(s.Card, "userdata", Name) }

// Load reads the kept config: internal storage's, else the card's.
func (s Store) Load() (*conf.Config, Where, error) {
	for _, w := range []Where{Internal, Card} {
		path := s.internal()
		if w == Card {
			path = s.onCard()
		}
		b, err := os.ReadFile(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, w, err
		}
		c, err := conf.Parse(string(b))
		return c, w, err
	}
	return nil, Nowhere, nil
}

// Import reads the file at path, keeps it, and deletes it from the card once kept. A file that isn't a
// tunnel config is left where it is, with the reason.
func (s Store) Import(path string) (*conf.Config, Where, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, Nowhere, err
	}
	if fi.Size() > conf.MaxSize {
		return nil, Nowhere, errors.New("too big to be a tunnel config")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, Nowhere, err
	}
	c, err := conf.Parse(string(b))
	if err != nil {
		return nil, Nowhere, err
	}
	w := Internal
	if err := os.MkdirAll(s.Keys, 0o700); err != nil || writeWhole(s.internal(), b) != nil {
		w = Card
		if err := os.MkdirAll(filepath.Dir(s.onCard()), 0o755); err != nil {
			return nil, Nowhere, err
		}
		if err := writeWhole(s.onCard(), b); err != nil {
			return nil, Nowhere, err
		}
	} else if old := s.onCard(); fileExists(old) { // an older copy kept on the card
		scrub(old)
		os.Remove(old)
	}
	scrub(path)
	if err := os.Remove(path); err != nil {
		return c, w, errors.New("kept, but the copy on the card couldn't be deleted: delete it yourself")
	}
	return c, w, nil
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// scrub overwrites a file with zeros, its own length, and syncs it, before it is deleted: a deleted
// file's bytes stay in the card's free space, where a recovery tool finds them, and these hold the
// private key. The card's controller may still keep an older copy of the blocks it remapped, so the
// file on the computer it came from, and the server, stay the places to trust.
func scrub(path string) {
	fi, err := os.Stat(path)
	if err != nil {
		return
	}
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return
	}
	f.Write(make([]byte, fi.Size()))
	f.Sync()
	f.Close()
}

// Forget deletes the kept config from both places.
func (s Store) Forget() error {
	var first error
	for _, p := range []string{s.internal(), s.onCard()} {
		scrub(p)
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) && first == nil {
			first = err
		}
	}
	return first
}

// Candidates are the .conf files in the card's top folder (root), by name: what a tunnel server's
// download is called (peer1.conf, wg0.conf, Phone.conf). Hidden files and the ._ files a Mac leaves are
// left out.
func Candidates(root string) []string {
	es, err := os.ReadDir(root)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range es {
		name := e.Name()
		if !e.Type().IsRegular() || strings.HasPrefix(name, ".") || !strings.EqualFold(filepath.Ext(name), ".conf") {
			continue
		}
		if fi, err := e.Info(); err != nil || fi.Size() > conf.MaxSize {
			continue
		}
		out = append(out, name)
	}
	slices.SortFunc(out, func(a, b string) int { return strings.Compare(strings.ToLower(a), strings.ToLower(b)) })
	if len(out) > MaxCandidates {
		out = out[:MaxCandidates]
	}
	return out
}

// writeWhole writes b to path, readable by its owner only, through a .tmp renamed into place.
func writeWhole(path string, b []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}
