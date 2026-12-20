// Package safefile writes and reads files as root where another user can make links and files of their
// own: /tmp, sticky but without fs.protected_symlinks on the Q2, and a card that can hold links (one Q2 Pod
// mounts with ntfs-3g). It never follows a link at the path it is given: a file is written through a new
// one of its own, made with O_EXCL beside it and renamed into place (a link there is replaced, never
// written through), appended to only when it is this user's, and read back from /tmp only when it is this
// user's and no one else can write it.
package safefile

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
)

// ErrNotOurs: the file is a link, not a plain file, or someone else's to change. ErrTooBig: past the most
// a read takes.
var (
	ErrNotOurs = errors.New("not a file of this app's own")
	ErrTooBig  = errors.New("too big")
)

// WriteFile writes b to path whole, with perm: through a new file beside it, never opened through a link,
// renamed over path, so a reader sees the old file or the new one, and a link at path is replaced rather
// than followed.
func WriteFile(path string, b []byte, perm os.FileMode) error {
	if err := folderOK(path); err != nil {
		return err
	}
	tmp, f, err := create(path, perm)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		os.Remove(tmp)
	}
	return err
}

// create makes a new file beside path, of a name no one could have made first.
func create(path string, perm os.FileMode) (string, *os.File, error) {
	var err error
	for i := 0; i < 5; i++ {
		var r [6]byte
		rand.Read(r[:])
		tmp := path + ".tmp-" + hex.EncodeToString(r[:])
		var f *os.File
		f, err = os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|noFollow, perm)
		if err == nil {
			return tmp, f, nil
		}
		if !errors.Is(err, fs.ErrExist) {
			break
		}
	}
	return "", nil, err
}

// Append adds b to the end of path, made with perm if missing. A link at path, or a file someone else
// made there, is removed and the file made again as this user's.
func Append(path string, b []byte, perm os.FileMode) error {
	f, err := openAppend(path, perm)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

func openAppend(path string, perm os.FileMode) (*os.File, error) {
	if err := folderOK(path); err != nil {
		return nil, err
	}
	for i := 0; i < 3; i++ {
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE|noFollow, perm)
		if err == nil {
			if fi, err := f.Stat(); err == nil && fi.Mode().IsRegular() && owned(fi) {
				return f, nil
			}
			f.Close()
		}
		if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
	}
	return nil, ErrNotOurs
}

// Read reads path whole, up to max bytes, when it is a plain file (not a link): what a card holds. Errors
// are os.ReadFile's (fs.ErrNotExist for a missing file), ErrNotOurs for a link or anything but a file, and
// one saying so past max.
func Read(path string, max int64) ([]byte, error) {
	f, err := openRead(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return readMax(f, max)
}

// ReadOwn is Read for a file this user made in a place anyone can write (/tmp): it must be this user's,
// and writable by no one else.
func ReadOwn(path string, max int64) ([]byte, error) {
	f, err := openRead(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !owned(fi) || othersWrite(fi) {
		return nil, ErrNotOurs
	}
	return readMax(f, max)
}

func openRead(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|noFollow, 0)
	if err != nil {
		if isLoop(err) {
			return nil, ErrNotOurs
		}
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || isLink(path) {
		f.Close()
		return nil, ErrNotOurs
	}
	return f, nil
}

func readMax(f *os.File, max int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, fmt.Errorf("%s: %w", filepath.Base(f.Name()), ErrTooBig)
	}
	return b, nil
}

// OpenExisting opens path for writing in place, when it is a plain file (not a link): to overwrite a file
// before it is deleted.
func OpenExisting(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|noFollow, 0)
	if err != nil {
		if isLoop(err) {
			return nil, ErrNotOurs
		}
		return nil, err
	}
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() || isLink(path) {
		f.Close()
		return nil, ErrNotOurs
	}
	return f, nil
}

// folderOK checks that the folder path is in is one, not a link to another.
func folderOK(path string) error {
	fi, err := os.Lstat(filepath.Dir(path))
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return ErrNotOurs
	}
	return nil
}

// isLink is whether path itself is a link (where O_NOFOLLOW isn't there to refuse one).
func isLink(path string) bool {
	fi, err := os.Lstat(path)
	return err == nil && fi.Mode()&fs.ModeSymlink != 0
}

// Rewrite writes b over the file at path in place, made with perm if missing, following links only when
// this user made them (/etc/resolv.conf, a link to /tmp/resolv.conf, which a DHCP client rewrites in
// place too). A link someone else made, or a file at the end that isn't this user's alone, is refused.
func Rewrite(path string, b []byte, perm os.FileMode) error {
	end, err := resolveOwned(path)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(end, os.O_WRONLY|os.O_TRUNC|noFollow, 0)
	if errors.Is(err, fs.ErrNotExist) {
		f, err = os.OpenFile(end, os.O_WRONLY|os.O_CREATE|os.O_EXCL|noFollow, perm)
	}
	if err != nil {
		if isLoop(err) {
			return ErrNotOurs
		}
		return err
	}
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() || !owned(fi) || othersWrite(fi) {
		f.Close()
		return ErrNotOurs
	}
	_, err = f.Write(b)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// resolveOwned follows the links at path that this user made, to the file they end at (which may not be
// there yet).
func resolveOwned(path string) (string, error) {
	for i := 0; i < 8; i++ {
		fi, err := os.Lstat(path)
		if errors.Is(err, fs.ErrNotExist) {
			return path, nil
		}
		if err != nil {
			return "", err
		}
		if fi.Mode()&fs.ModeSymlink == 0 {
			return path, nil
		}
		if !owned(fi) {
			return "", ErrNotOurs
		}
		to, err := os.Readlink(path)
		if err != nil {
			return "", err
		}
		if !filepath.IsAbs(to) {
			to = filepath.Join(filepath.Dir(path), to)
		}
		path = to
	}
	return "", ErrNotOurs
}
