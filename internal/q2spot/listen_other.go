//go:build !unix

package q2spot

import "net"

// private: Windows (where the tests run) has no modes to hold a socket to its owner.
const private = false

func listenPrivate(path string) (net.Listener, error) { return net.Listen("unix", path) }
