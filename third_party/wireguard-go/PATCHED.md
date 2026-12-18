# wireguard-go, patched for q2-tunnel

A copy of golang.zx2c4.com/wireguard v0.0.0-20261024220952-b3bc704ef0ee (MIT, LICENSE), used through a
`replace` in q2-tunnel's go.mod. Three changes, each marked `q2-tunnel:` in the code:

- `device/queueconstants_default.go`: packet buffers of 2016 bytes (upstream: 65535) and at most 1024
  of each per pool (upstream: no limit), as upstream's own Windows and iOS builds have them. Upstream's
  sizes let a song downloading through the tunnel hold tens of MiB on a Shanling Q2, which has 128 MiB.
- `conn/features_linux.go`: UDP offload (GSO/GRO) reported unsupported, so it is never used.
- `conn/controlfns_linux.go`: UDP_GRO never switched on for the socket.

To take a newer upstream: copy it over this folder and make the three changes again.
