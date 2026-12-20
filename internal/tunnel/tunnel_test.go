package tunnel

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"q2-tunnel/internal/conf"
	"q2-tunnel/internal/relay"

	"golang.org/x/crypto/curve25519"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

type keyPair struct{ priv, pub [32]byte }

func newKey(t *testing.T) keyPair {
	t.Helper()
	var k keyPair
	rand.Read(k.priv[:])
	k.priv[0] &= 248
	k.priv[31] = k.priv[31]&127 | 64
	pub, err := curve25519.X25519(k.priv[:], curve25519.Basepoint)
	if err != nil {
		t.Fatal(err)
	}
	copy(k.pub[:], pub)
	return k
}

func b64(k [32]byte) string { return base64.StdEncoding.EncodeToString(k[:]) }

func freeUDPPort(t *testing.T) int {
	t.Helper()
	c, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).Port
}

// homeServer is the far end, as a home tunnel server runs it: its own userspace device on 10.8.0.1,
// listening on port, letting the Q2's key in as 10.8.0.2, with a web page on 10.8.0.1:80.
func homeServer(t *testing.T, server, q2 keyPair, port int) {
	t.Helper()
	tdev, tnet, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.8.0.1")}, nil, 1280)
	if err != nil {
		t.Fatal(err)
	}
	dev := device.NewDevice(tdev, conn.NewStdNetBind(), &device.Logger{Verbosef: device.DiscardLogf, Errorf: t.Logf})
	t.Cleanup(dev.Close)
	if err := dev.IpcSet(fmt.Sprintf("private_key=%s\nlisten_port=%d\npublic_key=%s\nallowed_ip=10.8.0.2/32\n",
		hex.EncodeToString(server.priv[:]), port, hex.EncodeToString(q2.pub[:]))); err != nil {
		t.Fatal(err)
	}
	u, err := tnet.ListenUDPAddrPort(netip.MustParseAddrPort("10.8.0.1:53")) // a home DNS server: echoes
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { u.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := u.ReadFrom(buf)
			if err != nil {
				return
			}
			u.WriteTo(append([]byte("home:"), buf[:n]...), from)
		}
	}()
	l, err := tnet.ListenTCPAddrPort(netip.MustParseAddrPort("10.8.0.1:80"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go http.Serve(l, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/big" { // full-size packets all the way: what stalled on a phone's hotspot at 1420
			w.Write(bytes.Repeat([]byte("music  "), 300<<10/7))
			return
		}
		io.WriteString(w, "hello from home")
	}))
}

// The Q2's end: its config as a file would give it, the server's name looked up by Resolve.
func q2Config(t *testing.T, server, q2 keyPair, endpoint string) *conf.Config {
	t.Helper()
	c, err := conf.Parse(fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.8.0.2/24\n[Peer]\nPublicKey = %s\nEndpoint = %s\nAllowedIPs = 10.8.0.0/24\n",
		b64(q2.priv), b64(server.pub), endpoint))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func get(t *testing.T, tun *Tunnel, addr string) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := tun.Dial(ctx, "tcp", addr)
	if err != nil {
		return "", err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	fmt.Fprintf(c, "GET / HTTP/1.0\r\nHost: home\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return string(b), err
}

// The whole way: the Q2's tunnel looks the home server's name up, shakes hands with it over UDP, and
// a connection opened inside it reaches the web page on the far side.
func TestReachesHomeServer(t *testing.T) {
	server, q2 := newKey(t), newKey(t)
	port := freeUDPPort(t)
	homeServer(t, server, q2, port)

	var looked []string
	tun := &Tunnel{Logf: t.Logf, Resolve: func(ctx context.Context, host string) ([]netip.Addr, error) {
		looked = append(looked, host)
		return []netip.Addr{netip.MustParseAddr("::1"), netip.MustParseAddr("127.0.0.1")}, nil // IPv4 first
	}}
	defer tun.Close()
	if err := tun.Configure(context.Background(), q2Config(t, server, q2, fmt.Sprintf("home.example.org:%d", port)), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := tun.Dial(context.Background(), "tcp", "10.8.0.1:80"); !errors.Is(err, ErrDown) {
		t.Fatalf("dial before up: %v", err)
	}
	if err := tun.SetUp(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	body, err := get(t, tun, "10.8.0.1:80")
	if err != nil || body != "hello from home" {
		t.Fatalf("body %q, err %v", body, err)
	}
	st := tun.Status()
	if !st.Up || !st.Fresh(time.Now()) || st.Tx == 0 || st.Rx == 0 || st.Endpoint != fmt.Sprintf("127.0.0.1:%d", port) {
		t.Fatalf("status %+v", st)
	}
	if len(looked) != 1 || looked[0] != "home.example.org" {
		t.Fatalf("looked up %q", looked)
	}

	if err := tun.SetUp(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if st := tun.Status(); st.Up {
		t.Fatalf("still up: %+v", st)
	}
	if _, err := tun.Dial(context.Background(), "tcp", "10.8.0.1:80"); !errors.Is(err, ErrDown) {
		t.Fatalf("dial after down: %v", err)
	}
	// up again, as when the Q2 leaves home a second time: a new device, a new handshake
	if err := tun.SetUp(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	if body, err := get(t, tun, "10.8.0.1:80"); err != nil || body != "hello from home" {
		t.Fatalf("second time: %q, %v", body, err)
	}
}

// A name that can't be looked up leaves the tunnel up with the reason, and Maintain's next look finds
// it: a Q2 whose Wi-Fi's DNS answers a few seconds after the link comes up.
func TestLookupRetried(t *testing.T) {
	server, q2 := newKey(t), newKey(t)
	port := freeUDPPort(t)
	homeServer(t, server, q2, port)
	fail := true
	tun := &Tunnel{Logf: t.Logf, Resolve: func(ctx context.Context, host string) ([]netip.Addr, error) {
		if fail {
			return nil, errors.New("no DNS yet")
		}
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}}
	defer tun.Close()
	tun.Configure(context.Background(), q2Config(t, server, q2, fmt.Sprintf("home.example.org:%d", port)), 0)
	if err := tun.SetUp(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	if st := tun.Status(); !strings.Contains(st.ResolveErr, "home.example.org") || st.Endpoint != "" {
		t.Fatalf("status %+v", st)
	}
	if !tun.needsLookup() {
		t.Fatal("an unresolved name isn't looked up again")
	}
	fail = false
	tun.resolve(context.Background())
	if body, err := get(t, tun, "10.8.0.1:80"); err != nil || body != "hello from home" {
		t.Fatalf("after the retry: %q, %v", body, err)
	}
	if tun.needsLookup() {
		t.Fatal("looked up again with a fresh handshake")
	}
}

// An address in the file is used as it is, never looked up.
func TestAddressEndpointNotLookedUp(t *testing.T) {
	tun := &Tunnel{Resolve: func(context.Context, string) ([]netip.Addr, error) {
		t.Fatal("looked up an address")
		return nil, nil
	}}
	ep, err := tun.lookup(context.Background(), "[2001:db8::7]:51820")
	if err != nil || ep != netip.MustParseAddrPort("[2001:db8::7]:51820") {
		t.Fatalf("%v %v", ep, err)
	}
}

func TestReadStatus(t *testing.T) {
	var s Status
	readStatus("private_key=aa\nlisten_port=1\npublic_key=bb\nlast_handshake_time_sec=100\nlast_handshake_time_nsec=5\nrx_bytes=10\ntx_bytes=20\n"+
		"public_key=cc\nlast_handshake_time_sec=300\nlast_handshake_time_nsec=0\nrx_bytes=1\ntx_bytes=2\nerrno=0\n", &s)
	if s.LastHandshake != time.Unix(300, 0) || s.Rx != 11 || s.Tx != 22 {
		t.Fatalf("%+v", s)
	}
	var none Status
	readStatus("public_key=bb\nlast_handshake_time_sec=0\nlast_handshake_time_nsec=0\n", &none)
	if !none.LastHandshake.IsZero() || none.Fresh(time.Now()) {
		t.Fatalf("no handshake read as %v", none.LastHandshake)
	}
}

// The way an app on the Q2 goes: it connects to an address answering on the Q2 itself (127.0.0.1 here;
// the home server's address on lo on the Q2), the relay takes the connection and opens one through the
// tunnel to the home server's own address, and the page comes back through both.
func TestAppThroughRelayAndTunnel(t *testing.T) {
	server, q2 := newKey(t), newKey(t)
	port := freeUDPPort(t)
	homeServer(t, server, q2, port)
	tun := &Tunnel{Logf: t.Logf}
	defer tun.Close()
	tun.Configure(context.Background(), q2Config(t, server, q2, fmt.Sprintf("127.0.0.1:%d", port)), 0)
	if err := tun.SetUp(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	l, _ := net.Listen("tcp4", "127.0.0.1:0")
	local := netip.MustParseAddrPort(l.Addr().String())
	l.Close()
	r := &relay.Relay{Dial: tun.Dial}
	defer r.Close()
	if errs := r.Sync([]relay.Target{{Listen: local, Dial: netip.MustParseAddrPort("10.8.0.1:80")}}); len(errs) != 0 {
		t.Fatal(errs)
	}
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Get("http://" + local.String() + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if b, _ := io.ReadAll(resp.Body); string(b) != "hello from home" {
		t.Fatalf("body %q", b)
	}
}

// A packet size chosen on the page below the config's, with an IPv6 address in the config as wg-easy
// gives one (IPv6 itself needs 1280): the tunnel still comes up, and a long body arrives whole.
func TestChosenPacketSize(t *testing.T) {
	server, q2 := newKey(t), newKey(t)
	port := freeUDPPort(t)
	homeServer(t, server, q2, port)
	c, err := conf.Parse(fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.8.0.2/24, fdcc:ad94:bacf:61a4::cafe:2/112\nMTU = 1420\n"+
		"[Peer]\nPublicKey = %s\nEndpoint = 127.0.0.1:%d\nAllowedIPs = 10.8.0.0/24\n", b64(q2.priv), b64(server.pub), port))
	if err != nil {
		t.Fatal(err)
	}
	for _, mtu := range []int{1200, 1420, 0} {
		tun := &Tunnel{Logf: t.Logf}
		if err := tun.Configure(context.Background(), c, mtu); err != nil {
			t.Fatal(err)
		}
		if err := tun.SetUp(context.Background(), true); err != nil {
			t.Fatalf("mtu %d: %v", mtu, err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		conn, err := tun.Dial(ctx, "tcp", "10.8.0.1:80")
		if err != nil {
			t.Fatalf("mtu %d: %v", mtu, err)
		}
		conn.SetDeadline(time.Now().Add(10 * time.Second))
		fmt.Fprintf(conn, "GET /big HTTP/1.0\r\nHost: home\r\n\r\n")
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatalf("mtu %d: %v", mtu, err)
		}
		b, err := io.ReadAll(resp.Body)
		if err != nil || len(b) != 300<<10/7*len("music  ") {
			t.Fatalf("mtu %d: %d bytes, %v", mtu, len(b), err)
		}
		conn.Close()
		cancel()
		tun.Close()
	}
}

// UDP goes through the tunnel too, as a home name's question to the home DNS server does away from home
// (internal/dnsfwd dials it with the tunnel's Dial).
func TestUDPThroughTunnel(t *testing.T) {
	server, q2 := newKey(t), newKey(t)
	port := freeUDPPort(t)
	homeServer(t, server, q2, port)
	tun := &Tunnel{Logf: t.Logf}
	defer tun.Close()
	tun.Configure(context.Background(), q2Config(t, server, q2, fmt.Sprintf("127.0.0.1:%d", port)), 0)
	if err := tun.SetUp(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := tun.Dial(ctx, "udp", "10.8.0.1:53")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	buf := make([]byte, 64)
	for i := 0; ; i++ { // the first datagram may wait on the handshake: ask again until it answers
		c.Write([]byte("question"))
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, err := c.Read(buf)
		if err == nil {
			if string(buf[:n]) != "home:question" {
				t.Fatalf("got %q", buf[:n])
			}
			return
		}
		if i == 4 {
			t.Fatalf("no answer: %v", err)
		}
	}
}
