// Package conf reads the tunnel's config file: the [Interface] and [Peer] sections a home tunnel server
// hands out for each device (wg-quick's format). Only what a userspace client uses is read. The keys
// wg-quick runs as shell commands (PreUp, PostUp, PreDown, PostDown) and the ones about a host's own
// routing (Table, FwMark, SaveConfig) are skipped and never acted on.
package conf

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

// MaxSize is the largest config file read: a few peers' worth of lines.
const MaxSize = 64 << 10

// Key is a Curve25519 key, written in the file as 44 characters of base64.
type Key [32]byte

func parseKey(s string) (Key, error) {
	var k Key
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != len(k) {
		return k, errors.New("isn't a key (44 characters of base64)")
	}
	copy(k[:], b)
	return k, nil
}

// Hex is the key as wireguard-go's configuration protocol writes it.
func (k Key) Hex() string { return hex.EncodeToString(k[:]) }

// Peer is one [Peer] section: the home server.
type Peer struct {
	PublicKey    Key
	PresharedKey *Key           // nil when none
	Endpoint     string         // host:port as written, a name or an address
	AllowedIPs   []netip.Prefix // what may go through this peer
	Keepalive    int            // PersistentKeepalive in seconds; 0 is off
}

// Config is a whole file.
type Config struct {
	PrivateKey Key
	Addresses  []netip.Prefix // the Q2's own addresses inside the tunnel
	DNS        []netip.Addr   // name servers inside the tunnel; search domains in the line are left out
	MTU        int            // as the file gives it, 0 when it names none; PacketSize is what is used
	ListenPort int            // 0 is any
	Peers      []Peer
}

// MaxMTU is the largest packet the tunnel carries, whatever the file says. Servers hand out 1420
// (wg-easy's default), which with the tunnel's own headers outgrows many mobile networks: there a
// connection opens, then stalls at the first full-size packet from home. 1280 fits every network the
// Q2 is likely to be on, phone hotspots and tunnelled hotel Wi-Fi among them.
const MaxMTU = 1280

// Parse reads a config file. Its error names the line.
func Parse(text string) (*Config, error) {
	if len(text) > MaxSize {
		return nil, errors.New("the file is too big to be a tunnel config")
	}
	var c Config
	section := ""
	sawInterface, sawKey := false, false
	var peer *Peer
	for n, raw := range strings.Split(text, "\n") {
		line := raw
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		line = strings.TrimSpace(strings.TrimPrefix(line, "\ufeff"))
		if line == "" {
			continue
		}
		bad := func(format string, a ...any) error {
			return fmt.Errorf("line %d: %s", n+1, fmt.Sprintf(format, a...))
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			switch section {
			case "interface":
				if sawInterface {
					return nil, bad("a second [Interface]")
				}
				sawInterface = true
			case "peer":
				c.Peers = append(c.Peers, Peer{})
				peer = &c.Peers[len(c.Peers)-1]
			default:
				return nil, bad("unknown section [%s]", line[1:len(line)-1])
			}
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return nil, bad("expected Key = Value")
		}
		key, val := strings.ToLower(strings.TrimSpace(k)), strings.TrimSpace(v)
		switch section {
		case "interface":
			switch key {
			case "privatekey":
				pk, err := parseKey(val)
				if err != nil {
					return nil, bad("PrivateKey %v", err)
				}
				c.PrivateKey, sawKey = pk, true
			case "address":
				for _, f := range list(val) {
					p, err := prefixOrAddr(f)
					if err != nil {
						return nil, bad("Address %q isn't an address", f)
					}
					c.Addresses = append(c.Addresses, p)
				}
			case "dns":
				for _, f := range list(val) {
					if a, err := netip.ParseAddr(f); err == nil {
						c.DNS = append(c.DNS, a.Unmap())
					} // a search domain: not used
				}
			case "mtu":
				m, err := strconv.Atoi(val)
				if err != nil || m < 576 || m > 9000 {
					return nil, bad("MTU %q isn't 576 to 9000", val)
				}
				c.MTU = m
			case "listenport":
				p, err := strconv.ParseUint(val, 10, 16)
				if err != nil {
					return nil, bad("ListenPort %q isn't a port", val)
				}
				c.ListenPort = int(p)
			case "table", "fwmark", "saveconfig", "preup", "postup", "predown", "postdown":
				// the host's routing and its shell hooks: nothing a userspace client does
			default:
				return nil, bad("unknown key %q in [Interface]", strings.TrimSpace(k))
			}
		case "peer":
			switch key {
			case "publickey":
				pk, err := parseKey(val)
				if err != nil {
					return nil, bad("PublicKey %v", err)
				}
				peer.PublicKey = pk
			case "presharedkey":
				psk, err := parseKey(val)
				if err != nil {
					return nil, bad("PresharedKey %v", err)
				}
				peer.PresharedKey = &psk
			case "endpoint":
				host, port, err := net.SplitHostPort(val)
				if p, perr := strconv.ParseUint(port, 10, 16); err != nil || host == "" || perr != nil || p == 0 {
					return nil, bad("Endpoint %q isn't host:port", val)
				}
				peer.Endpoint = val
			case "allowedips":
				for _, f := range list(val) {
					p, err := prefixOrAddr(f)
					if err != nil {
						return nil, bad("AllowedIPs %q isn't an address or range", f)
					}
					peer.AllowedIPs = append(peer.AllowedIPs, p.Masked())
				}
			case "persistentkeepalive":
				if strings.EqualFold(val, "off") {
					peer.Keepalive = 0
					continue
				}
				s, err := strconv.ParseUint(val, 10, 16)
				if err != nil {
					return nil, bad("PersistentKeepalive %q isn't seconds", val)
				}
				peer.Keepalive = int(s)
			default:
				return nil, bad("unknown key %q in [Peer]", strings.TrimSpace(k))
			}
		default:
			return nil, bad("%q before [Interface]", strings.TrimSpace(k))
		}
	}
	switch {
	case !sawInterface || !sawKey:
		return nil, errors.New("no [Interface] with a PrivateKey")
	case !hasIPv4(c.Addresses):
		return nil, errors.New("[Interface] has no IPv4 Address")
	case len(c.Peers) == 0:
		return nil, errors.New("no [Peer]")
	}
	for i, p := range c.Peers {
		switch {
		case p.PublicKey == (Key{}):
			return nil, fmt.Errorf("[Peer] %d has no PublicKey", i+1)
		case p.Endpoint == "":
			return nil, fmt.Errorf("[Peer] %d has no Endpoint: the Q2 needs the home server's address", i+1)
		case len(p.AllowedIPs) == 0:
			return nil, fmt.Errorf("[Peer] %d has no AllowedIPs", i+1)
		}
	}
	return &c, nil
}

// list splits a comma-separated value, its items trimmed and empty ones left out.
func list(v string) []string {
	var out []string
	for _, f := range strings.Split(v, ",") {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}

// prefixOrAddr reads 10.8.0.2/24, or 10.8.0.2 as 10.8.0.2/32.
func prefixOrAddr(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return p, err
		}
		return netip.PrefixFrom(p.Addr().Unmap(), p.Bits()), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), nil
}

func hasIPv4(ps []netip.Prefix) bool {
	for _, p := range ps {
		if p.Addr().Is4() {
			return true
		}
	}
	return false
}

// LocalAddrs are the Q2's addresses inside the tunnel, for its network stack.
func (c *Config) LocalAddrs() []netip.Addr {
	out := make([]netip.Addr, len(c.Addresses))
	for i, p := range c.Addresses {
		out[i] = p.Addr()
	}
	return out
}

// Allows is whether a goes through one of the peers: inside one of their AllowedIPs.
func (c *Config) Allows(a netip.Addr) bool {
	for _, p := range c.Peers {
		for _, r := range p.AllowedIPs {
			if r.Contains(a) {
				return true
			}
		}
	}
	return false
}

// Hosts are the single IPv4 addresses the peers allow (AllowedIPs entries of /32), such as the server's
// own address inside the tunnel: home servers the file names by itself, besides the ones listed on the
// page.
func (c *Config) Hosts() []netip.Addr {
	var out []netip.Addr
	for _, p := range c.Peers {
		for _, r := range p.AllowedIPs {
			if r.Addr().Is4() && r.IsSingleIP() && !contains(out, r.Addr()) {
				out = append(out, r.Addr())
			}
		}
	}
	return out
}

func contains(as []netip.Addr, a netip.Addr) bool {
	for _, x := range as {
		if x == a {
			return true
		}
	}
	return false
}

// PacketSize is the MTU the tunnel uses: the file's when it is smaller than MaxMTU, else MaxMTU.
func (c *Config) PacketSize() int {
	if c.MTU > 0 && c.MTU < MaxMTU {
		return c.MTU
	}
	return MaxMTU
}

// UAPI is the configuration wireguard-go takes (IpcSet) for the keys, the peers and their AllowedIPs.
// Endpoints are left out: a name must be looked up first, and each is set on its own (EndpointUAPI).
func (c *Config) UAPI() string {
	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%s\n", c.PrivateKey.Hex())
	if c.ListenPort > 0 {
		fmt.Fprintf(&b, "listen_port=%d\n", c.ListenPort)
	}
	b.WriteString("replace_peers=true\n")
	for _, p := range c.Peers {
		fmt.Fprintf(&b, "public_key=%s\n", p.PublicKey.Hex())
		if p.PresharedKey != nil {
			fmt.Fprintf(&b, "preshared_key=%s\n", p.PresharedKey.Hex())
		}
		if p.Keepalive > 0 {
			fmt.Fprintf(&b, "persistent_keepalive_interval=%d\n", p.Keepalive)
		}
		b.WriteString("replace_allowed_ips=true\n")
		for _, r := range p.AllowedIPs {
			fmt.Fprintf(&b, "allowed_ip=%s\n", r)
		}
	}
	return b.String()
}

// EndpointUAPI sets one peer's endpoint, already an address.
func EndpointUAPI(peer Key, ep netip.AddrPort) string {
	return fmt.Sprintf("public_key=%s\nupdate_only=true\nendpoint=%s\n", peer.Hex(), ep)
}
