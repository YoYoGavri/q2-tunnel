//go:build linux

package tunnel

import "golang.zx2c4.com/wireguard/device"

// The Q2 has 128 MiB. The wireguard-go built must be the patched copy in third_party/wireguard-go
// (PATCHED.md), whose packet buffers fit one packet: upstream's are 64 KiB each, which a song downloading
// through the tunnel multiplied into tens of MiB. Upstream's size doesn't build here (a negative array
// length), so the patch can't be lost without notice.
var _ [2048 - device.MaxSegmentSize]struct{}
