//go:build unix

package safefile

import (
	"errors"
	"io/fs"
	"os"
	"syscall"
)

const noFollow = syscall.O_NOFOLLOW

// isLoop is whether an open failed on a link at the path (O_NOFOLLOW's ELOOP).
func isLoop(err error) bool { return errors.Is(err, syscall.ELOOP) }

// owned is whether this process's user owns the file.
func owned(fi fs.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Geteuid()
}

// othersWrite is whether a group or other users may write the file.
func othersWrite(fi fs.FileInfo) bool { return fi.Mode().Perm()&0o022 != 0 }
