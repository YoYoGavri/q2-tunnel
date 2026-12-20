package dnsfwd

import (
	"context"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// fakeDNS is a name server on 127.0.0.1. With a zone it answers the names in it (their IPv4 addresses)
// and NXDOMAIN for the rest; without one, every IPv4 question with any. Other questions get no records.
// With truncate its UDP answers are cut short (TC) and only TCP gives the records; with rcode set, every
// answer is that rcode alone.
type fakeDNS struct {
	zone     map[string]string
	any      string
	ttl      uint32
	truncate bool
	rcode    dnsmessage.RCode

	addr      netip.AddrPort
	udp, tcp  atomic.Int32
	mu        sync.Mutex
	questions []string // "A nas.lan."
}

func (f *fakeDNS) asked() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.questions)
}

func (f *fakeDNS) answer(q []byte, tc bool) []byte {
	var p dnsmessage.Parser
	h, _ := p.Start(q)
	qu, _ := p.Question()
	f.mu.Lock()
	f.questions = append(f.questions, strings.TrimPrefix(qu.Type.String(), "Type")+" "+qu.Name.String())
	f.mu.Unlock()
	addr := f.any
	rcode := f.rcode
	if f.zone != nil {
		var ok bool
		if addr, ok = f.zone[strings.ToLower(qu.Name.String())]; !ok && rcode == 0 {
			rcode = dnsmessage.RCodeNameError
		}
	}
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true, Truncated: tc, RCode: rcode})
	b.StartQuestions()
	b.Question(qu)
	if !tc && rcode == 0 && qu.Type == dnsmessage.TypeA {
		b.StartAnswers()
		b.AResource(dnsmessage.ResourceHeader{Name: qu.Name, Class: dnsmessage.ClassINET, TTL: f.ttl},
			dnsmessage.AResource{A: netip.MustParseAddr(addr).As4()})
	}
	out, _ := b.Finish()
	return out
}

func serve(t *testing.T, f *fakeDNS) *fakeDNS {
	t.Helper()
	l, pc := freePair(t)
	f.addr = netip.MustParseAddrPort(l.Addr().String())
	t.Cleanup(func() { pc.Close(); l.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			f.udp.Add(1)
			pc.WriteTo(f.answer(buf[:n], f.truncate), from)
		}
	}()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			f.tcp.Add(1)
			go func() {
				defer c.Close()
				q, err := readTCP(c)
				if err != nil {
					return
				}
				out := f.answer(q, false)
				c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(out))), out...))
			}()
		}
	}()
	return f
}

// homeZone is a home DNS server's: a local record, a public name pointing home, and a public name.
var homeZone = map[string]string{
	"nas.lan.":                "192.168.1.20",
	"music.home.example.com.": "192.168.1.20",
	"www.example.org.":        "93.184.216.34",
}

const wifiAddr = "203.0.113.7" // what the Wi-Fi's server answers every name with

func homeNet(a netip.Addr) bool { return netip.MustParsePrefix("192.168.1.0/24").Contains(a) }

// freePair listens on 127.0.0.1 with TCP and UDP at one port number, tried at random below the ports
// the system hands out by itself: on Windows, among those, blocks of one protocol's or the other's are
// kept, and the two free ports of the same number are hard to come by.
func freePair(t *testing.T) (net.Listener, net.PacketConn) {
	t.Helper()
	var err error
	for i := 0; i < 50; i++ {
		addr := fmt.Sprintf("127.0.0.1:%d", 20000+rand.IntN(10000))
		var l net.Listener
		if l, err = net.Listen("tcp", addr); err != nil {
			continue
		}
		var pc net.PacketConn
		if pc, err = net.ListenPacket("udp", addr); err != nil {
			l.Close()
			continue
		}
		return l, pc
	}
	t.Fatal(err)
	return nil, nil
}

// start serves s on 127.0.0.1, UDP and TCP, until the test ends.
func start(t *testing.T, s *Server) string {
	t.Helper()
	l, pc := freePair(t)
	addr := l.Addr().String()
	l.Close()
	pc.Close()
	for i := 0; ; i++ {
		ctx, cancel := context.WithCancel(context.Background())
		err := s.Start(ctx, addr)
		if err == nil {
			t.Cleanup(cancel)
			return addr
		}
		cancel()
		if i == 9 {
			t.Fatal(err)
		}
		l, pc = freePair(t) // taken meanwhile: another
		addr = l.Addr().String()
		l.Close()
		pc.Close()
	}
}

func query(t *testing.T, server, name string, typ dnsmessage.Type) dnsmessage.Message {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 42, RecursionDesired: true})
	b.StartQuestions()
	b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(name), Type: typ, Class: dnsmessage.ClassINET})
	q, _ := b.Finish()
	c, err := net.Dial("udp", server)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	c.Write(q)
	buf := make([]byte, 1500)
	n, err := c.Read(buf)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	var m dnsmessage.Message
	if err := m.Unpack(buf[:n]); err != nil {
		t.Fatal(err)
	}
	if m.Header.ID != 42 {
		t.Fatalf("id %d", m.Header.ID)
	}
	return m
}

func a(t *testing.T, m dnsmessage.Message) string {
	t.Helper()
	if len(m.Answers) != 1 {
		t.Fatalf("%d answers, rcode %v", len(m.Answers), m.Header.RCode)
	}
	return netip.AddrFrom4(m.Answers[0].Body.(*dnsmessage.AResource).A).String()
}

var direct = func(ctx context.Context, network, addr string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, network, addr)
}

// names is the app's side: the names placed at home, and the home server's health. With full, it takes
// no new name.
type names struct {
	mu      sync.Mutex
	known   map[string][]netip.Addr
	unknown []string
	health  []bool
	full    bool
}

func (n *names) Known(name string) []netip.Addr {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.known[name]
}
func (n *names) has(name string) bool { return len(n.Known(name)) > 0 }
func (n *names) Learn(name string, addrs []netip.Addr) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	if _, had := n.known[name]; !had && n.full {
		return false
	}
	if n.known == nil {
		n.known = map[string][]netip.Addr{}
	}
	n.known[name] = addrs
	return true
}
func (n *names) Unlearn(name string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	delete(n.known, name)
	n.unknown = append(n.unknown, name)
}
func (n *names) Health(_ netip.AddrPort, ok bool) {
	n.mu.Lock()
	n.health = append(n.health, ok)
	n.mu.Unlock()
}

func server(home Home, wifi *fakeDNS, n *names) *Server {
	s := &Server{Home: func() Home { return home }, Known: n.Known, Learn: n.Learn, Unlearn: n.Unlearn, Health: n.Health,
		Timeout: 300 * time.Millisecond}
	if wifi != nil {
		s.Upstream = func() []netip.AddrPort { return []netip.AddrPort{wifi.addr} }
	}
	return s
}

// The home server is asked first: a name it places at home (a local record, or a public name pointing
// home) gets its answer and is learned, and the Wi-Fi's server never hears it; a name it places elsewhere
// gets the Wi-Fi's answer, and for a while goes straight there.
func TestHomeNamesByTheirAnswer(t *testing.T) {
	home := serve(t, &fakeDNS{zone: homeZone, ttl: 300})
	wifi := serve(t, &fakeDNS{any: wifiAddr, ttl: 60})
	var n names
	srv := start(t, server(Home{Server: home.addr, Dial: direct, Inside: homeNet}, wifi, &n))
	for _, name := range []string{"nas.lan.", "NAS.lan.", "music.home.example.com."} {
		if got := a(t, query(t, srv, name, dnsmessage.TypeA)); got != "192.168.1.20" {
			t.Fatalf("%s: %v", name, got)
		}
	}
	for _, name := range []string{"www.example.org.", "nowhere.example.net.", "www.example.org."} {
		if got := a(t, query(t, srv, name, dnsmessage.TypeA)); got != wifiAddr {
			t.Fatalf("%s: %v", name, got)
		}
	}
	for _, q := range wifi.asked() {
		if strings.Contains(q, "nas.lan") || strings.Contains(q, "music.home") {
			t.Fatalf("the Wi-Fi's server was asked %s", q)
		}
	}
	if !n.has("nas.lan") || !n.has("music.home.example.com") || n.has("www.example.org") {
		t.Fatalf("learned %v", n.known)
	}
	if got := home.asked(); len(got) != 5 || len(slices.DeleteFunc(slices.Clone(got), func(q string) bool { return q != "A www.example.org." })) != 1 {
		t.Fatalf("home asked %v: a name placed elsewhere was asked again", got)
	}
}

// A name the app doesn't take (too many new ones lately) is answered as any other: by the Wi-Fi's server,
// its home address never carried.
func TestNameNotTaken(t *testing.T) {
	home := serve(t, &fakeDNS{zone: homeZone, ttl: 300})
	wifi := serve(t, &fakeDNS{any: wifiAddr})
	n := names{full: true}
	srv := start(t, server(Home{Server: home.addr, Dial: direct, Inside: homeNet}, wifi, &n))
	if got := a(t, query(t, srv, "nas.lan.", dnsmessage.TypeA)); got != wifiAddr || n.has("nas.lan") {
		t.Fatalf("%v, known %v", got, n.known)
	}
}

// A home name's IPv6 question gets no addresses, and isn't asked of the Wi-Fi's server; another name's
// goes to the Wi-Fi's.
func TestAAAA(t *testing.T) {
	home := serve(t, &fakeDNS{zone: homeZone, ttl: 300})
	wifi := serve(t, &fakeDNS{any: wifiAddr})
	var n names
	srv := start(t, server(Home{Server: home.addr, Dial: direct, Inside: homeNet}, wifi, &n))
	m := query(t, srv, "nas.lan.", dnsmessage.TypeAAAA)
	if m.Header.RCode != dnsmessage.RCodeSuccess || len(m.Answers) != 0 || !n.has("nas.lan") {
		t.Fatalf("rcode %v answers %d known %v", m.Header.RCode, len(m.Answers), n.known)
	}
	query(t, srv, "www.example.org.", dnsmessage.TypeAAAA)
	if got := wifi.asked(); !slices.Equal(got, []string{"AAAA www.example.org."}) {
		t.Fatalf("the Wi-Fi's server was asked %v", got)
	}
}

// A name placed at home before is never asked of the Wi-Fi's server: with the home server out of reach
// (off, or the tunnel still connecting) or not answering, its IPv4 question gets the addresses the home
// server gave last, so the app's connection waits on the tunnel; its other questions get no records.
func TestKnownNameAnsweredFromLast(t *testing.T) {
	wifi := serve(t, &fakeDNS{any: wifiAddr})
	dead := netip.MustParseAddrPort("127.0.0.1:1") // nothing answers there
	for what, home := range map[string]Home{
		"no server":     {Dial: direct, Inside: homeNet},
		"out of reach":  {Server: dead, Inside: homeNet},
		"not answering": {Server: dead, Dial: direct, Inside: homeNet},
	} {
		n := names{known: map[string][]netip.Addr{"nas.lan": {netip.MustParseAddr("192.168.1.20")}}}
		srv := start(t, server(home, wifi, &n))
		m := query(t, srv, "nas.lan.", dnsmessage.TypeA)
		if got := a(t, m); got != "192.168.1.20" || m.Answers[0].Header.TTL != staleTTL {
			t.Fatalf("%s: %v ttl %d", what, got, m.Answers[0].Header.TTL)
		}
		for _, typ := range []dnsmessage.Type{dnsmessage.TypeAAAA, dnsmessage.TypeSRV} {
			if m := query(t, srv, "nas.lan.", typ); m.Header.RCode != dnsmessage.RCodeSuccess || len(m.Answers) != 0 {
				t.Fatalf("%s %v: rcode %v, %d answers", what, typ, m.Header.RCode, len(m.Answers))
			}
		}
		if got := a(t, query(t, srv, "www.example.org.", dnsmessage.TypeA)); got != wifiAddr {
			t.Fatalf("%s: another name got %v", what, got)
		}
		if !n.has("nas.lan") {
			t.Fatalf("%s: forgotten", what)
		}
	}
	for _, q := range wifi.asked() {
		if strings.Contains(q, "nas.lan") {
			t.Fatalf("the Wi-Fi's server was asked %s", q)
		}
	}
}

// A home server that doesn't answer is passed over for a while: a name not placed at home goes straight
// to the Wi-Fi's server rather than waiting on it each time; its health is reported.
func TestQuietHomeServerPassedOver(t *testing.T) {
	wifi := serve(t, &fakeDNS{any: wifiAddr})
	var n names
	s := server(Home{Server: netip.MustParseAddrPort("127.0.0.1:1"), Dial: direct, Inside: homeNet}, wifi, &n)
	srv := start(t, s)
	if got := a(t, query(t, srv, "one.example.org.", dnsmessage.TypeA)); got != wifiAddr {
		t.Fatal(got)
	}
	began := time.Now()
	if got := a(t, query(t, srv, "two.example.org.", dnsmessage.TypeA)); got != wifiAddr || time.Since(began) >= s.Timeout {
		t.Fatalf("%v after %v", got, time.Since(began))
	}
	if !slices.Equal(n.health, []bool{false}) {
		t.Fatalf("health %v", n.health)
	}
}

// A known name the home server no longer places at home is known no more, and goes to the Wi-Fi's server.
func TestUnlearn(t *testing.T) {
	home := serve(t, &fakeDNS{zone: homeZone})
	wifi := serve(t, &fakeDNS{any: wifiAddr})
	n := names{known: map[string][]netip.Addr{"old.lan": {netip.MustParseAddr("192.168.1.9")}}}
	srv := start(t, server(Home{Server: home.addr, Dial: direct, Inside: homeNet}, wifi, &n))
	if got := a(t, query(t, srv, "old.lan.", dnsmessage.TypeA)); got != wifiAddr || n.has("old.lan") {
		t.Fatalf("%v, known %v", got, n.known)
	}
}

// A home server's failure (SERVFAIL) is no answer: a known name gets its last addresses, and isn't dropped.
func TestHomeServerFailure(t *testing.T) {
	home := serve(t, &fakeDNS{zone: homeZone, rcode: dnsmessage.RCodeServerFailure})
	wifi := serve(t, &fakeDNS{any: wifiAddr})
	n := names{known: map[string][]netip.Addr{"nas.lan": {netip.MustParseAddr("192.168.1.20")}}}
	srv := start(t, server(Home{Server: home.addr, Dial: direct, Inside: homeNet}, wifi, &n))
	if got := a(t, query(t, srv, "nas.lan.", dnsmessage.TypeA)); got != "192.168.1.20" || !n.has("nas.lan") {
		t.Fatalf("%v, known %v", got, n.known)
	}
	if got := a(t, query(t, srv, "www.example.org.", dnsmessage.TypeA)); got != wifiAddr {
		t.Fatal(got)
	}
}

// An answer too long for UDP (TC) is asked again over TCP.
func TestTruncatedRetriedOverTCP(t *testing.T) {
	home := serve(t, &fakeDNS{zone: homeZone, ttl: 120, truncate: true})
	var n names
	if got := a(t, query(t, start(t, server(Home{Server: home.addr, Dial: direct, Inside: homeNet}, nil, &n)), "nas.lan.", dnsmessage.TypeA)); got != "192.168.1.20" {
		t.Fatal(got)
	}
	if home.udp.Load() != 1 || home.tcp.Load() != 1 || !n.has("nas.lan") {
		t.Fatalf("udp %d tcp %d known %v", home.udp.Load(), home.tcp.Load(), n.known)
	}
}

// Without a home server everything goes to the Wi-Fi's servers, the first that answers.
func TestNoHomeForwardsEverything(t *testing.T) {
	wifi := serve(t, &fakeDNS{any: wifiAddr})
	s := &Server{Home: func() Home { return Home{} },
		Upstream: func() []netip.AddrPort {
			return []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:1"), wifi.addr}
		}, Timeout: 200 * time.Millisecond}
	if got := a(t, query(t, start(t, s), "nas.lan.", dnsmessage.TypeA)); got != wifiAddr {
		t.Fatal(got)
	}
}

func TestTCPQueryToUs(t *testing.T) {
	home := serve(t, &fakeDNS{zone: homeZone})
	var n names
	srv := start(t, server(Home{Server: home.addr, Dial: direct, Inside: homeNet}, nil, &n))
	c, err := net.Dial("tcp", srv)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 7})
	b.StartQuestions()
	b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName("nas.lan."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET})
	q, _ := b.Finish()
	c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...))
	out, err := readTCP(c)
	if err != nil {
		t.Fatal(err)
	}
	var m dnsmessage.Message
	if m.Unpack(out) != nil || m.Header.ID != 7 || a(t, m) != "192.168.1.20" {
		t.Fatalf("%+v", m)
	}
}

// A question lost on the way (the first through a tunnel still shaking hands) is sent again.
func TestLostQuestionResent(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	f := &fakeDNS{zone: homeZone}
	var got atomic.Int32
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if got.Add(1) == 1 {
				continue // the first is lost
			}
			pc.WriteTo(f.answer(buf[:n], false), from)
		}
	}()
	var n names
	s := server(Home{Server: netip.MustParseAddrPort(pc.LocalAddr().String()), Dial: direct, Inside: homeNet}, nil, &n)
	s.Timeout = 2 * time.Second
	if a := a(t, query(t, start(t, s), "nas.lan.", dnsmessage.TypeA)); a != "192.168.1.20" || got.Load() != 2 {
		t.Fatalf("%v after %d questions", a, got.Load())
	}
}

// Probe tells a name server from a refusing one, and from nothing.
func TestProbe(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	if !Probe(ctx, direct, serve(t, &fakeDNS{zone: homeZone}).addr) {
		t.Fatal("a name server (NXDOMAIN) not taken")
	}
	if Probe(ctx, direct, serve(t, &fakeDNS{zone: homeZone, rcode: dnsmessage.RCodeRefused}).addr) {
		t.Fatal("a refusing server taken")
	}
	if Probe(ctx, direct, netip.MustParseAddrPort("127.0.0.1:1")) {
		t.Fatal("nothing taken")
	}
}
