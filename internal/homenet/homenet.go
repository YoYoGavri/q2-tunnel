// Package homenet tells which network the Q2 is on: its Wi-Fi's name (SSID), from wpa_supplicant, its
// gateway's address and MAC, from the kernel's routing and ARP tables, and the Q2's own addresses. The
// app goes straight to the home server on a network saved as home, and through the tunnel anywhere else.
// Adapted from q2-jellyfin's internal/q2 (MIT, third_party/q2-jellyfin/LICENSE).
package homenet

import (
	"bufio"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// Network names a network: its Wi-Fi's name and its gateway's MAC address. Either is "" when it can't
// be read. The gateway's MAC is the same on every access point and band of a home network, so another
// network (a hotel's, with the same 192.168.x addresses) has another. Neither is a secret (a MAC is in
// every Wi-Fi frame's clear header), so both are checked: a copy of both is a targeted attack.
//
// Security is its key management as wpa_supplicant reports it (WPA2-PSK, SAE, NONE for an open one). The
// Q2 joins a network of a saved name only with that network's password, so a copy of a home Wi-Fi needs
// its password too; an open one needs nothing, and isn't taken as a home (Open).
//
// DNS, kept for a saved home alone, are the private name servers it hands out: where its own DNS server
// may be, to look for away from home. Same doesn't look at them.
type Network struct {
	SSID     string       `json:"ssid,omitempty"`
	Gateway  string       `json:"gateway,omitempty"`
	Security string       `json:"security,omitempty"`
	DNS      []netip.Addr `json:"dns,omitempty"`
}

// Open is whether the network has no password: anyone can copy it.
func (n Network) Open() bool { return n.Security == "NONE" }

// Same reports whether now is the network n was read on: n knows its gateway's MAC (a Wi-Fi name
// alone is anyone's to copy) and every part n knows matches now's. A part now can't read counts as
// different, and an open network is never the same: it would take no password to copy.
func (n Network) Same(now Network) bool {
	return n.Gateway != "" && n.Gateway == now.Gateway && (n.SSID == "" || n.SSID == now.SSID) &&
		(n.Security == "" || n.Security == now.Security) && !now.Open()
}

// Here is the network the Q2 is on now, with the addresses the tunnel must not take from it.
type Here struct {
	Network
	GatewayIP netip.Addr   // the default route's gateway; invalid without one
	Own       []netip.Addr // the Q2's IPv4 addresses on its interfaces but lo
}

// Where the Q2's system keeps them: stock wpa_supplicant's control sockets (ctrl_interface in its
// wpa_supplicant.conf, which the stock player's own Wi-Fi page asks too), and the kernel's tables.
var (
	WPADir    = "/var/run/wpa_supplicant"
	RouteFile = "/proc/net/route"
	ARPFile   = "/proc/net/arp"
)

// Current reads the network the Q2 is on now.
func Current() Here {
	h := Quick()
	st := wifiStatus()
	h.SSID, h.Security = st["ssid"], st["key_mgmt"]
	if h.GatewayIP.IsValid() {
		h.Gateway = gatewayMAC(h.GatewayIP)
	}
	return h
}

// Quick reads the network's addresses alone, from the kernel's tables, without waiting: no Wi-Fi name
// or router MAC, so it never reads as home.
func Quick() Here {
	return Here{GatewayIP: defaultGateway(), Own: ownAddrs()}
}

// ownAddrs are the IPv4 addresses on every interface but loopback ones (where the tunnel's own are).
func ownAddrs() []netip.Addr {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []netip.Addr
	for _, i := range ifs {
		if i.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Is4() {
				out = append(out, p.Addr())
			}
		}
	}
	return out
}

var wpaSeq atomic.Int64

// wifiStatus is wpa_supplicant's STATUS for the network it is connected to (ssid, key_mgmt, ...), asked
// over its control socket, or nil when it isn't connected or can't be asked.
func wifiStatus() map[string]string {
	ents, _ := os.ReadDir(WPADir)
	for _, e := range ents { // a socket per interface: wlan0 on the Q2
		if st := wpaStatus(filepath.Join(WPADir, e.Name())); st["ssid"] != "" {
			return st
		}
	}
	return nil
}

// wpaStatus is a control socket's STATUS answer as its key=value lines, or nil. Each request binds its
// own reply socket, so requests at once don't take each other's answers.
func wpaStatus(path string) map[string]string {
	local := filepath.Join(os.TempDir(), fmt.Sprintf("q2-tunnel-wpa-%d-%d", os.Getpid(), wpaSeq.Add(1)))
	c, err := net.DialUnix("unixgram", &net.UnixAddr{Name: local, Net: "unixgram"}, &net.UnixAddr{Name: path, Net: "unixgram"})
	defer os.Remove(local) // bound before the connect, so also when the dial fails
	if err != nil {
		return nil
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(time.Second))
	if _, err := c.Write([]byte("STATUS")); err != nil {
		return nil
	}
	b := make([]byte, 4096)
	n, err := c.Read(b)
	if err != nil {
		return nil
	}
	st := map[string]string{}
	for _, line := range strings.Split(string(b[:n]), "\n") {
		if k, v, ok := strings.Cut(line, "="); ok {
			st[k] = v
		}
	}
	if st["wpa_state"] != "COMPLETED" { // not connected: its last ssid isn't this network's
		return nil
	}
	return st
}

// gatewayMAC is gw's MAC address, or "". An entry not yet (or no longer) in the ARP table is asked for
// by sending the gateway one UDP packet (the discard port), which makes the kernel look its MAC up,
// waiting past the kernel's first resend.
func gatewayMAC(gw netip.Addr) string {
	if mac := arpMAC(gw); mac != "" {
		return mac
	}
	if c, err := net.DialTimeout("udp", netip.AddrPortFrom(gw, 9).String(), time.Second); err == nil {
		c.Write([]byte{0})
		c.Close()
	}
	for range 30 { // 1.5 s: the kernel sends its ARP request again after 1 s
		time.Sleep(50 * time.Millisecond)
		if mac := arpMAC(gw); mac != "" {
			return mac
		}
	}
	return ""
}

// defaultGateway is the IPv4 default route's gateway in /proc/net/route, or an invalid address.
func defaultGateway() netip.Addr {
	f, err := os.Open(RouteFile)
	if err != nil {
		return netip.Addr{}
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() { // Iface Destination Gateway Flags ...: hex, the gateway's bytes in host (little-endian) order
		x := strings.Fields(sc.Text())
		if len(x) < 4 || x[1] != "00000000" {
			continue
		}
		g, err1 := strconv.ParseUint(x[2], 16, 32)
		fl, err2 := strconv.ParseUint(x[3], 16, 32)
		if err1 != nil || err2 != nil || fl&2 == 0 || g == 0 { // RTF_GATEWAY
			continue
		}
		return netip.AddrFrom4([4]byte{byte(g), byte(g >> 8), byte(g >> 16), byte(g >> 24)})
	}
	return netip.Addr{}
}

// arpMAC is ip's MAC in /proc/net/arp when the entry is complete, or "".
func arpMAC(ip netip.Addr) string {
	f, err := os.Open(ARPFile)
	if err != nil {
		return ""
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() { // IP address, HW type, Flags, HW address, Mask, Device
		x := strings.Fields(sc.Text())
		if len(x) < 4 || x[0] != ip.String() {
			continue
		}
		fl, err := strconv.ParseUint(strings.TrimPrefix(x[2], "0x"), 16, 32)
		if err == nil && fl&2 != 0 && x[3] != "00:00:00:00:00:00" { // ATF_COM
			return strings.ToLower(x[3])
		}
	}
	return ""
}
