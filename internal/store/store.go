// Package store keeps the tunnel config, whose private key lets anyone in as this Q2, off what a computer
// or another app can read on the SD card. It goes in the Q2's internal storage (/mnt/data/apps/tunnel,
// root only). If internal storage can't take it, Q2 Vault seals it on the card, with a key Vault keeps
// in internal storage, and it is read back and compared before anything else goes. Only when neither can
// keep it, and the user agrees, is it kept in plain text in the app's folder on the card, and the page
// warns of it. It is brought in from a .conf file the user copies to the card's top folder, deleted once
// kept.
package store

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"q2-tunnel/internal/conf"
	"q2-tunnel/internal/safefile"
	"q2-tunnel/internal/vault"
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
	Card           // in plain text in the app's folder on the card: neither internal storage nor Vault took it
	Vault          // sealed by Q2 Vault on the card: internal storage didn't take it
)

// Sealer is Q2 Vault (VaultClient), or a test's.
type Sealer interface {
	Installed() bool
	Get() ([]byte, error)
	Put([]byte) error
	Delete() error
}

// VaultClient is the Q2 Vault on the Q2, through its client (internal/vault).
type VaultClient struct{}

func (VaultClient) Installed() bool {
	_, err := os.Stat(vault.Installed)
	return err == nil
}
func (VaultClient) Get() ([]byte, error) { return vault.Get() }
func (VaultClient) Put(b []byte) error   { return vault.Put(b) }
func (VaultClient) Delete() error        { return vault.Delete() }

// vaultMax is the most Vault keeps for an app.
const vaultMax = 16 << 10

// How long the store waits on Vault, whose client waits up to 15 s on a Vault that is starting: a load
// (the app's start mustn't wait; it asks again later, ErrWaiting), and each of a seal's two steps (the
// page has 15 s to answer).
var (
	loadWait = 3 * time.Second
	sealWait = 5 * time.Second
)

// Store is where the config may be. Keys is the internal storage folder, Card the app's card folder,
// Vault Q2 Vault (nil: none).
type Store struct {
	Keys, Card string
	Vault      Sealer
}

func (s Store) internal() string { return filepath.Join(s.Keys, Name) }
func (s Store) onCard() string   { return filepath.Join(s.Card, "userdata", Name) }

// sealedMark, in the app's card folder, says Vault holds the config ("sealed"), or still holds one that
// was forgotten or replaced ("forget": Settle deletes it).
func (s Store) sealedMark() string { return filepath.Join(s.Card, "userdata", Name+".vault") }

const (
	markSealed = "sealed\n"
	markForget = "forget\n"
)

func (s Store) mark() string {
	b, _ := safefile.Read(s.sealedMark(), 64)
	return string(b)
}

// ErrWaiting is Load's error while the config is sealed in Vault and Vault isn't answering: it starts
// with Wi-Fi, so the app asks again in a moment.
var ErrWaiting = errors.New("it's sealed in Vault, which isn't running yet. It starts with Wi-Fi, or open it in Library → Apps")

// PlainText is Import's error when internal storage can't take the config and Vault can't either (Why
// says why): it is kept on the card, in plain text, only with the user's yes (ImportOnCard).
type PlainText struct{ Why string }

func (e *PlainText) Error() string { return "the Q2's internal storage can't take it, and " + e.Why }

// absent is whether a read error means the file isn't there: missing, or a file where a folder on its
// path should be (a broken /mnt/data, where Linux says ENOTDIR).
func absent(err error) bool { return errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) }

// readFile reads a kept config, never through a link (an NTFS card can hold one), replaced in tests.
var readFile = func(path string) ([]byte, error) { return safefile.Read(path, conf.MaxSize) }

// within runs f, giving up after wait with vault.ErrUnavailable (f still ends in its own time).
func within[T any](wait time.Duration, f func() (T, error)) (T, error) {
	type answer struct {
		v   T
		err error
	}
	ch := make(chan answer, 1)
	go func() { v, err := f(); ch <- answer{v, err} }()
	select {
	case a := <-ch:
		return a.v, a.err
	case <-time.After(wait):
		var zero T
		return zero, vault.ErrUnavailable
	}
}

// notNow is whether a Vault error is "not now": closed or starting, the card away, no answer.
func notNow(err error) bool {
	return errors.Is(err, vault.ErrNoVault) || errors.Is(err, vault.ErrUnavailable) || errors.Is(err, vault.ErrCardAway)
}

// Load reads the kept config: internal storage's, else Vault's, else the card's. One in plain text on the
// card (an earlier version kept it there) moves to internal storage, or into Vault, if either takes it now.
// Any other read error is reported, as is a config that doesn't parse.
func (s Store) Load() (*conf.Config, Where, error) {
	b, err := readFile(s.internal())
	switch {
	case err == nil:
		c, err := conf.Parse(string(b))
		return c, Internal, err
	case !absent(err):
		return nil, Internal, err
	}

	if s.mark() == markSealed {
		var err error
		if s.Vault == nil {
			err = vault.ErrNoVault
		} else {
			b, err = within(loadWait, s.Vault.Get)
		}
		switch {
		case err == nil:
			c, err := conf.Parse(string(b))
			if err == nil && os.MkdirAll(s.Keys, 0o700) == nil && writeWhole(s.internal(), b) == nil {
				s.dropVault() // internal storage takes it again: back there
				return c, Internal, nil
			}
			return c, Vault, err
		case notNow(err):
			return nil, Vault, ErrWaiting
		case errors.Is(err, vault.ErrNone): // erased in Vault (Erase All Logins): it's gone
			os.Remove(s.sealedMark())
			return nil, Nowhere, errors.New("Vault no longer has it. Set Up again")
		}
		return nil, Vault, errors.New("Vault: " + err.Error())
	}

	b, err = readFile(s.onCard())
	switch {
	case absent(err):
		return nil, Nowhere, nil
	case err != nil:
		return nil, Card, err
	}
	c, err := conf.Parse(string(b))
	if err != nil {
		return nil, Card, err
	}
	if w, _ := s.keep(b); w != Nowhere {
		s.dropCard()
		return c, w, nil
	}
	return c, Card, nil
}

// keep puts b where it's safest: internal storage, else sealed in Vault. Neither taking it, it's
// Nowhere, with why.
func (s Store) keep(b []byte) (Where, string) {
	if os.MkdirAll(s.Keys, 0o700) == nil && writeWhole(s.internal(), b) == nil {
		s.dropVault()
		return Internal, ""
	}
	if why := s.seal(b); why != "" {
		return Nowhere, why
	}
	return Vault, ""
}

// seal has Vault keep b, and checks that it does: Put, then Get, the same bytes, then the card's mark.
// Otherwise it says why not, and nothing is taken as sealed.
func (s Store) seal(b []byte) string {
	switch {
	case s.Vault == nil || !s.Vault.Installed():
		return "Vault isn't installed"
	case len(b) > vaultMax:
		return "it's too big for Vault"
	}
	_, err := within(sealWait, func() (struct{}, error) { return struct{}{}, s.Vault.Put(b) })
	if err == nil {
		var got []byte
		if got, err = within(sealWait, s.Vault.Get); err == nil && !bytes.Equal(got, b) {
			err = errors.New("it gave back something else")
		}
	}
	switch {
	case err == nil:
		if err := os.MkdirAll(filepath.Dir(s.sealedMark()), 0o755); err != nil || writeWhole(s.sealedMark(), []byte(markSealed)) != nil {
			return "the card didn't take Vault's mark"
		}
		return ""
	case errors.Is(err, vault.ErrNoVault):
		return "Vault isn't running"
	case notNow(err):
		return "Vault didn't answer"
	case errors.Is(err, vault.ErrNotVault):
		return "what answers as Vault isn't it"
	}
	return "Vault didn't take it: " + err.Error()
}

// dropVault marks a config sealed in Vault for deleting, which Settle does.
func (s Store) dropVault() {
	if s.mark() != "" {
		writeWhole(s.sealedMark(), []byte(markForget))
	}
}

// dropCard scrubs and deletes a plain copy on the card.
func (s Store) dropCard() {
	if p := s.onCard(); fileExists(p) {
		scrub(p)
		os.Remove(p)
	}
}

// Pending is whether Vault still holds a config that was forgotten or replaced: Settle deletes it.
func (s Store) Pending() bool { return s.mark() == markForget }

// Settle deletes from Vault the config Pending says it still holds. It can wait on Vault: call it away
// from the page and the start.
func (s Store) Settle() error {
	if !s.Pending() {
		return nil
	}
	if s.Vault == nil {
		return vault.ErrNoVault
	}
	if err := s.Vault.Delete(); err != nil {
		return err
	}
	if s.Pending() { // not sealed again meanwhile
		return os.Remove(s.sealedMark())
	}
	return nil
}

// Import reads the file at path, keeps it (internal storage, else Vault), and deletes it from the card
// once kept. Neither taking it, the file is left where it is, with a *PlainText error: ImportOnCard keeps
// it on the card in plain text, with the user's yes. A file that isn't a tunnel config is left where it
// is, with the reason.
func (s Store) Import(path string) (*conf.Config, Where, error) {
	b, c, err := read(path)
	if err != nil {
		return nil, Nowhere, err
	}
	w, why := s.keep(b)
	if w == Nowhere {
		return nil, Nowhere, &PlainText{why}
	}
	s.dropCard()
	return c, w, done(path)
}

// ImportOnCard keeps the file at path in plain text in the app's folder on the card, the user having
// agreed, and deletes it from the card's top folder.
func (s Store) ImportOnCard(path string) (*conf.Config, Where, error) {
	b, c, err := read(path)
	if err != nil {
		return nil, Nowhere, err
	}
	if err := os.MkdirAll(filepath.Dir(s.onCard()), 0o755); err != nil {
		return nil, Nowhere, err
	}
	if err := writeWhole(s.onCard(), b); err != nil {
		return nil, Nowhere, err
	}
	scrub(s.internal())
	os.Remove(s.internal())
	s.dropVault()
	return c, Card, done(path)
}

// read reads a config file and checks it.
func read(path string) ([]byte, *conf.Config, error) {
	b, err := safefile.Read(path, conf.MaxSize)
	switch {
	case errors.Is(err, safefile.ErrTooBig):
		return nil, nil, errors.New("too big to be a tunnel config")
	case errors.Is(err, safefile.ErrNotOurs):
		return nil, nil, errors.New("not a plain file")
	case err != nil:
		return nil, nil, err
	}
	c, err := conf.Parse(string(b))
	if err != nil {
		return nil, nil, err
	}
	return b, c, nil
}

// done scrubs and deletes the imported file, now kept.
func done(path string) error {
	scrub(path)
	if err := os.Remove(path); err != nil {
		return errors.New("kept, but the copy on the card couldn't be deleted: delete it yourself")
	}
	return nil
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
	f, err := safefile.OpenExisting(path) // never a link: it would zero whatever it points to
	if err != nil {
		return
	}
	defer f.Close()
	if fi, err := f.Stat(); err == nil {
		f.Write(make([]byte, fi.Size()))
		f.Sync()
	}
}

// Forget deletes the kept config from internal storage and the card, and marks one sealed in Vault for
// deleting (Pending), which Settle does.
func (s Store) Forget() error {
	var first error
	for _, p := range []string{s.internal(), s.onCard()} {
		scrub(p)
		if err := os.Remove(p); err != nil && !absent(err) && first == nil {
			first = err
		}
	}
	s.dropVault()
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

// writeWhole writes b to path whole, readable by its owner only, never through a link: internal/safefile.
func writeWhole(path string, b []byte) error { return safefile.WriteFile(path, b, 0o600) }
