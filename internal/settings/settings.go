// Package settings reads and writes the user's choices in the app's card folder (.tunnel/userdata, which
// an update never replaces), and the wifi=1 line of its q2app that starts it with Wi-Fi. Files are written
// whole, to a .tmp beside them and renamed, so a card pulled mid-write keeps the old one.
package settings

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"q2-tunnel/internal/homenet"
	"q2-tunnel/internal/safefile"
)

// File is the settings, under the app's card folder.
const File = "userdata/settings.json"

// Limits on what the page can add: a home has a few servers, and a few Wi-Fis (a 5 GHz name, an
// extender's, a second home).
const (
	MaxHosts = 16
	MaxHomes = 4
)

// DefaultPorts every home address listens on: web (80, 443, where most web apps and reverse proxies
// answer), Navidrome (4533), Jellyfin (8096, 8920) and Plex (32400).
var DefaultPorts = []uint16{80, 443, 4533, 8096, 8920, 32400}

// PacketSizes are the sizes Settings → Packet Size offers besides Automatic (conf.PacketSize, 1280 or
// less): 1420, the size servers hand out, for a network known to carry it; smaller ones for a network
// where 1280 still stalls.
var PacketSizes = []int{1420, 1380, 1340, 1200}

// Settings are the user's choices.
type Settings struct {
	Hosts    []netip.Addr      `json:"hosts,omitempty"`    // home servers' addresses, beyond the config's own
	Ports    []uint16          `json:"ports,omitempty"`    // beyond DefaultPorts
	Homes    []homenet.Network `json:"homes,omitempty"`    // networks where the home servers are reached directly
	Off      bool              `json:"off,omitempty"`      // turned off on the page
	WifiHold string            `json:"wifihold,omitempty"` // "always": keep Wi-Fi on while the app runs
	MTU      int               `json:"mtu,omitempty"`      // one of PacketSizes; 0 is Automatic

	// HomeDNS is the home DNS server typed on the page, whichever kind (a router, Pi-hole, AdGuard Home,
	// Unbound, dnsmasq, ...), at its address and port; unset, the app finds it (Automatic).
	HomeDNS   netip.AddrPort `json:"homedns,omitempty"`
	NamesOff  bool           `json:"namesoff,omitempty"`  // Home Names turned off on the page
	Keepalive string         `json:"keepalive,omitempty"` // "off": no keepalives whatever the config says; "": the config's
}

// Load reads dir's settings; a missing or unreadable file is the defaults.
func Load(dir string) Settings {
	var s Settings
	b, err := safefile.Read(filepath.Join(dir, File), maxFile)
	if err != nil || json.Unmarshal(b, &s) != nil {
		return Settings{}
	}
	s.Hosts = slices.DeleteFunc(s.Hosts, func(a netip.Addr) bool { return !a.Is4() })
	s.Ports = slices.DeleteFunc(s.Ports, func(p uint16) bool { return p == 0 })
	if s.WifiHold != "always" {
		s.WifiHold = ""
	}
	if !slices.Contains(PacketSizes, s.MTU) {
		s.MTU = 0
	}
	if !s.HomeDNS.Addr().Is4() || s.HomeDNS.Port() == 0 {
		s.HomeDNS = netip.AddrPort{}
	}
	if s.Keepalive != "off" {
		s.Keepalive = ""
	}
	return s
}

// ParseDNS reads a DNS server's address, with its port or without (53): 192.168.1.10, 192.168.1.10:5335.
// Empty is none.
func ParseDNS(text string) (netip.AddrPort, error) {
	text = strings.TrimSpace(text)
	if text == "" {
		return netip.AddrPort{}, nil
	}
	if a, err := netip.ParseAddr(text); err == nil && a.Is4() {
		return netip.AddrPortFrom(a, 53), nil
	}
	if ap, err := netip.ParseAddrPort(text); err == nil && ap.Addr().Is4() && ap.Port() != 0 {
		return ap, nil
	}
	return netip.AddrPort{}, fmt.Errorf("Type an address such as 192.168.1.10, or 192.168.1.10:5335")
}

// Save writes dir's settings.
func Save(dir string, s Settings) error {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	path := filepath.Join(dir, File)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return writeWhole(path, append(b, '\n'))
}

// IsHome is whether now is one of the saved homes.
func (s Settings) IsHome(now homenet.Network) bool {
	return slices.ContainsFunc(s.Homes, func(h homenet.Network) bool { return h.Same(now) })
}

// AllPorts are DefaultPorts and the extra ones, sorted, once each.
func (s Settings) AllPorts() []uint16 {
	out := slices.Clone(DefaultPorts)
	for _, p := range s.Ports {
		if !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	slices.Sort(out)
	return out
}

// ParsePorts reads a list of ports separated by commas or spaces, duplicates dropped, in its order.
func ParsePorts(text string) ([]uint16, error) {
	var out []uint16
	for _, f := range strings.FieldsFunc(text, func(r rune) bool { return r == ',' || r == ' ' }) {
		n, err := strconv.ParseUint(f, 10, 16)
		if err != nil || n == 0 {
			return nil, fmt.Errorf("%q isn't a port (1 to 65535)", f)
		}
		if !slices.Contains(out, uint16(n)) {
			out = append(out, uint16(n))
		}
	}
	return out, nil
}

// AutoStart is whether dir/q2app has wifi=1: Q2 Pod starts the app when Wi-Fi connects.
func AutoStart(dir string) bool {
	b, _ := safefile.Read(filepath.Join(dir, "q2app"), maxFile)
	for _, line := range strings.Split(string(b), "\n") {
		if k, v, _ := strings.Cut(strings.TrimRight(line, "\r"), "="); strings.TrimSpace(k) == "wifi" {
			return strings.TrimSpace(v) == "1"
		}
	}
	return false
}

// SetAutoStart puts wifi=1 in dir/q2app, or takes the wifi line out, leaving the other lines as they
// were. Q2 Pod reads it at its next scan of the card's apps. From q2-tailscale (MIT).
func SetAutoStart(dir string, on bool) error {
	path := filepath.Join(dir, "q2app")
	b, err := safefile.Read(path, maxFile)
	if err != nil {
		return err
	}
	var out []string
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimRight(line, "\r")
		if k, _, _ := strings.Cut(line, "="); strings.TrimSpace(k) == "wifi" || line == "" {
			continue
		}
		out = append(out, line)
	}
	if on {
		out = append(out, "wifi=1")
	}
	text := strings.Join(out, "\n") + "\n"
	if text == string(b) {
		return nil
	}
	return writeWhole(path, []byte(text))
}

// maxFile is the most read of a settings file: far more than they hold, little against a huge one left on
// the card by something else.
const maxFile = 64 << 10

// writeWhole writes b to path whole, never through a link (an NTFS card can hold one): internal/safefile.
func writeWhole(path string, b []byte) error { return safefile.WriteFile(path, b, 0o644) }
