package conf

import (
	"net/netip"
	"strings"
	"testing"
)

// keys made up for the tests: 32 bytes of base64 each
const (
	privKey = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk="
	pubKey  = "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg="
	pskKey  = "FpCyhws9cxwWoV4xELtfJvjJN+zQVRPISllRWgeopVE="
)

// a config as wg-easy or PiVPN hands one out, with wg-quick's extras the app skips
const sample = `[Interface]
PrivateKey = ` + privKey + `
Address = 10.8.0.2/24, fd42::2/64
DNS = 10.8.0.1, home.lan
MTU = 1420
PostUp = iptables -A FORWARD -i wg0 -j ACCEPT   # never run

[Peer]
PublicKey = ` + pubKey + `
PresharedKey = ` + pskKey + `
Endpoint = home.example.org:51820
AllowedIPs = 10.8.0.1/32, 192.168.1.0/24
PersistentKeepalive = 25
`

func TestParseSample(t *testing.T) {
	c, err := Parse(sample)
	if err != nil {
		t.Fatal(err)
	}
	if got := c.LocalAddrs(); len(got) != 2 || got[0] != netip.MustParseAddr("10.8.0.2") {
		t.Fatalf("addresses %v", got)
	}
	if len(c.DNS) != 1 || c.DNS[0] != netip.MustParseAddr("10.8.0.1") {
		t.Fatalf("dns %v: the search domain is left out", c.DNS)
	}
	if c.MTU != 1420 || c.PacketSize() != MaxMTU {
		t.Fatalf("mtu %d, packet size %d: wg-easy's 1420 stalls on mobile networks", c.MTU, c.PacketSize())
	}
	if small := (Config{MTU: 1200}); small.PacketSize() != 1200 {
		t.Fatalf("a smaller MTU in the file isn't kept: %d", small.PacketSize())
	}
	p := c.Peers[0]
	if p.Endpoint != "home.example.org:51820" || p.Keepalive != 25 || p.PresharedKey == nil {
		t.Fatalf("peer %+v", p)
	}
	if !c.Allows(netip.MustParseAddr("192.168.1.50")) || c.Allows(netip.MustParseAddr("192.168.2.1")) {
		t.Fatal("AllowedIPs not followed")
	}
	if h := c.Hosts(); len(h) != 1 || h[0] != netip.MustParseAddr("10.8.0.1") {
		t.Fatalf("hosts %v: only the /32 entry names a host", h)
	}
}

func TestUAPI(t *testing.T) {
	c, err := Parse(sample)
	if err != nil {
		t.Fatal(err)
	}
	u := c.UAPI()
	for _, want := range []string{
		"private_key=c809f3e5317e9575c9b5ed78b638b7ce530dabe85ddab614220241801ddf0669\n",
		"replace_peers=true\npublic_key=c5320103",
		"preshared_key=1690b2870b3d731c16a15e3110bb5f26f8c937ecd05513c84a59515a07a8a551\n",
		"persistent_keepalive_interval=25\nreplace_allowed_ips=true\nallowed_ip=10.8.0.1/32\nallowed_ip=192.168.1.0/24\n",
	} {
		if !strings.Contains(u, want) {
			t.Fatalf("UAPI lacks %q:\n%s", want, u)
		}
	}
	if strings.Contains(u, "endpoint") || strings.Contains(u, "iptables") {
		t.Fatalf("UAPI has an endpoint or a hook:\n%s", u)
	}
	ep := EndpointUAPI(c.Peers[0].PublicKey, netip.MustParseAddrPort("203.0.113.7:51820"))
	if !strings.HasSuffix(ep, "update_only=true\nendpoint=203.0.113.7:51820\n") {
		t.Fatalf("endpoint %q", ep)
	}
}

// Keys and sections are read in any case, as wg-quick reads them, and a CRLF file or a BOM is fine.
func TestCaseAndLineEnds(t *testing.T) {
	text := "\ufeff[interface]\r\nprivatekey=" + privKey + "\r\naddress=10.8.0.2\r\n[PEER]\r\npublickey=" + pubKey +
		"\r\nENDPOINT=[2001:db8::1]:51820\r\nallowedips=0.0.0.0/0\r\n"
	c, err := Parse(text)
	if err != nil {
		t.Fatal(err)
	}
	if c.Addresses[0] != netip.MustParsePrefix("10.8.0.2/32") || c.PacketSize() != MaxMTU {
		t.Fatalf("%+v", c)
	}
	if len(c.Hosts()) != 0 || !c.Allows(netip.MustParseAddr("192.168.1.50")) {
		t.Fatal("a full tunnel names no host but allows everything")
	}
}

func TestParseErrors(t *testing.T) {
	iface := "[Interface]\nPrivateKey = " + privKey + "\nAddress = 10.8.0.2/32\n"
	peer := "[Peer]\nPublicKey = " + pubKey + "\nEndpoint = 203.0.113.7:51820\nAllowedIPs = 10.8.0.1/32\n"
	for name, tc := range map[string]struct{ text, want string }{
		"no interface":   {peer, "no [Interface]"},
		"short key":      {"[Interface]\nPrivateKey = abc\n", "line 2: PrivateKey isn't a key"},
		"no ipv4":        {"[Interface]\nPrivateKey = " + privKey + "\nAddress = fd42::2/64\n" + peer, "no IPv4 Address"},
		"no peer":        {iface, "no [Peer]"},
		"no endpoint":    {iface + "[Peer]\nPublicKey = " + pubKey + "\nAllowedIPs = 10.8.0.1/32\n", "no Endpoint"},
		"bad endpoint":   {iface + "[Peer]\nPublicKey = " + pubKey + "\nEndpoint = home.example.org\n", "line 6: Endpoint"},
		"no allowed":     {iface + "[Peer]\nPublicKey = " + pubKey + "\nEndpoint = 203.0.113.7:51820\n", "no AllowedIPs"},
		"unknown key":    {iface + "Colour = blue\n" + peer, `line 4: unknown key "Colour"`},
		"unknown sect":   {"[Tunnel]\n", "unknown section [Tunnel]"},
		"before section": {"PrivateKey = " + privKey + "\n", "line 1:"},
		"no equals":      {iface + "Address\n", "line 4: expected Key = Value"},
		"second iface":   {iface + iface + peer, "a second [Interface]"},
		"too big":        {strings.Repeat("#", MaxSize+1), "too big"},
	} {
		_, err := Parse(tc.text)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err %v, want %q", name, err, tc.want)
		}
	}
}
