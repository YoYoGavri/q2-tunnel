//go:build !android && !ios && !windows

/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package device

import "golang.zx2c4.com/wireguard/conn"

const (
	QueueStagedSize            = conn.IdealBatchSize
	QueueOutboundSize          = 1024
	QueueInboundSize           = 1024
	QueueHandshakeSize         = 1024
	// q2-tunnel: buffers sized for one packet and pools capped, as wireguard-go's own Windows and iOS
	// builds have them. Upstream sizes each buffer for a 64 KiB UDP_GRO batch and lets the pools grow
	// without bound, so a TCP window of packets held in flight (a song downloading through the tunnel)
	// took tens of MiB on a 128 MiB Q2. UDP offload is off (conn/features_linux.go), so no read is
	// ever larger than one datagram; the tunnel's packets are 1420 bytes at most.
	MaxSegmentSize             = 2048 - 32
	PreallocatedBuffersPerPool = 1024
)
