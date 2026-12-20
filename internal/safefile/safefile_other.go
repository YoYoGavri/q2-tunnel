//go:build !unix

package safefile

import "io/fs"

// Elsewhere (Windows, where the tests also run) there is no O_NOFOLLOW, nor a file's owner or modes to
// check: isLink refuses a link, and every file counts as this user's alone.
const noFollow = 0

func isLoop(error) bool            { return false }
func owned(fs.FileInfo) bool       { return true }
func othersWrite(fs.FileInfo) bool { return false }
