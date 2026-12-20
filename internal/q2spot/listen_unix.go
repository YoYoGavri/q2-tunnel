//go:build unix

package q2spot

import (
	"net"
	"sync"
	"syscall"
)

// private: the socket's modes can be held to its owner.
const private = true

var umaskMu sync.Mutex

// listenPrivate listens on a Unix socket made with no permission but its owner's: the umask is the
// process's, so it is set only while the socket is made.
func listenPrivate(path string) (net.Listener, error) {
	umaskMu.Lock()
	defer umaskMu.Unlock()
	old := syscall.Umask(0o177)
	defer syscall.Umask(old)
	return net.Listen("unix", path)
}
