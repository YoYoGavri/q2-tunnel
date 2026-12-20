// Package dnsfwd is the Q2's name server while home names are on (127.0.0.1:53, first in resolv.conf).
//
// Each name is asked of the home DNS server first, whichever kind it is (a router, Pi-hole, AdGuard Home,
// Unbound, dnsmasq, Technitium, Windows Server, ...): directly at home, through the tunnel away. A name it
// answers with an address on the home network (a private address the tunnel carries) is a home name: that
// answer goes back, and its addresses are reported (Learn) so the app carries them through the tunnel
// before the asking app connects. Every other name goes to the Wi-Fi's own name servers, as without the
// app, so internet names keep the Wi-Fi's answers. No domain is set up: names only the home server knows
// (its local records, a router's .lan names) and public names that point home work alike.
//
// A name placed at home before (Known) is never asked of the Wi-Fi's servers: while the home server can't
// answer (the tunnel still connecting on a new Wi-Fi, say) it gets the addresses the home server gave last,
// so the asking app's connection waits on the tunnel rather than failing, and a café's DNS never gets to
// send the app, and its token, elsewhere. A home name's IPv6 question gets no addresses: the tunnel
// carries IPv4, and an app trying an IPv6 address first would wait on it.
//
// Adapted from q2-tailscale's internal/dnsd (MIT, third_party/q2-tailscale/LICENSE).
package dnsfwd

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// Dialer opens a connection to the home DNS server: a net.Dialer's at home, the tunnel's away.
type Dialer func(ctx context.Context, network, addr string) (net.Conn, error)

// Home is the home DNS server and the way to it now.
type Home struct {
	Server netip.AddrPort        // invalid: none known
	Dial   Dialer                // nil: it can't be reached now
	Inside func(netip.Addr) bool // whether an address is on the home network; nil: none is
}

func (h Home) reachable() bool { return h.Server.IsValid() && h.Dial != nil && h.Inside != nil }

// Server answers DNS on UDP and TCP.
type Server struct {
	Home     func() Home                                // read for each question
	Upstream func() []netip.AddrPort                    // the Wi-Fi's name servers, read for each question
	Known    func(name string) []netip.Addr             // where the home server placed name last; nil: not at home
	Learn    func(name string, addrs []netip.Addr) bool // it placed name at home, at addrs; false: not taken, so not home
	Unlearn  func(name string)                          // it placed a known name elsewhere, or knows it no more
	Health   func(server netip.AddrPort, ok bool)       // after each question asked of it: whether it answered
	Timeout  time.Duration                              // each server's wait; 2 s when 0, twice that for a known home name

	slots     chan struct{} // a UDP question being answered takes one (maxUDP)
	tcpSlots  chan struct{} // a TCP connection being served takes one (maxTCP)
	mu        sync.Mutex
	server    netip.AddrPort       // the home server the two below are about
	elsewhere map[string]time.Time // names it placed elsewhere lately, until when that holds
	quiet     time.Time            // until when it's passed over for names not known: it didn't answer
}

// How long a name the home server placed elsewhere goes straight to the Wi-Fi's servers: the answer's TTL
// within elsewhereMin and elsewhereMax, elsewhereNone for an answer without one (no such name, no
// address); elsewhereCap names at most. A home server that didn't answer is passed over for quietFor.
const (
	elsewhereMin  = time.Minute
	elsewhereMax  = 10 * time.Minute
	elsewhereNone = 5 * time.Minute
	elsewhereCap  = 512
	quietFor      = 30 * time.Second
)

// How many UDP questions are answered at once, and TCP connections served: past them, a question is
// dropped (the asking app asks again) and a connection closed, so a program asking without end can't take
// what the Q2 has of memory.
const (
	maxUDP = 32
	maxTCP = 8
)

// Start listens on addr (UDP and TCP) and serves until ctx ends; its error is the listen's (the port
// taken by another app's name server, say).
func (s *Server) Start(ctx context.Context, addr string) error {
	s.slots, s.tcpSlots = make(chan struct{}, maxUDP), make(chan struct{}, maxTCP)
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return err
	}
	l, err := net.Listen("tcp", addr)
	if err != nil {
		pc.Close()
		return err
	}
	go func() { <-ctx.Done(); pc.Close(); l.Close() }()
	go s.serveTCP(l)
	go s.serveUDP(pc)
	return nil
}

// ListenAndServe is Start, returning once ctx ends.
func (s *Server) ListenAndServe(ctx context.Context, addr string) error {
	if err := s.Start(ctx, addr); err != nil {
		return err
	}
	<-ctx.Done()
	return nil
}

func (s *Server) serveUDP(pc net.PacketConn) {
	buf := make([]byte, 1500)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		select {
		case s.slots <- struct{}{}:
		default:
			continue // too many at once: dropped
		}
		q := append([]byte(nil), buf[:n]...)
		go func() {
			defer func() { <-s.slots }()
			if out := s.answer(q); out != nil {
				pc.WriteTo(out, from)
			}
		}()
	}
}

func (s *Server) serveTCP(l net.Listener) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		select {
		case s.tcpSlots <- struct{}{}:
		default:
			c.Close() // too many at once
			continue
		}
		go func() {
			defer func() { <-s.tcpSlots }()
			defer c.Close()
			c.SetDeadline(time.Now().Add(10 * time.Second))
			for {
				q, err := readTCP(c)
				if err != nil {
					return
				}
				out := s.answer(q)
				if out == nil {
					return
				}
				c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(out))), out...))
			}
		}()
	}
}

func readTCP(c net.Conn) ([]byte, error) {
	var n [2]byte
	if _, err := io.ReadFull(c, n[:]); err != nil {
		return nil, err
	}
	b := make([]byte, binary.BigEndian.Uint16(n[:]))
	_, err := io.ReadFull(c, b)
	return b, err
}

func (s *Server) wait() time.Duration {
	if s.Timeout == 0 {
		return 2 * time.Second
	}
	return s.Timeout
}

// answer is the reply to one question; nil for a message that isn't one.
func (s *Server) answer(q []byte) []byte {
	var p dnsmessage.Parser
	h, err := p.Start(q)
	if err != nil || h.Response {
		return nil
	}
	question, err := p.Question()
	if err != nil {
		return nil
	}
	name := strings.TrimSuffix(strings.ToLower(question.Name.String()), ".")
	var home Home
	if s.Home != nil {
		home = s.Home()
	}
	var last []netip.Addr
	if s.Known != nil {
		last = s.Known(name)
	}
	known := len(last) > 0
	// what a known home name gets when the home server can't say: the addresses it gave last
	unanswered := func() []byte { return stale(h, question, last) }
	if known && question.Type == dnsmessage.TypeAAAA {
		return reply(h, question, dnsmessage.RCodeSuccess)
	}
	if !home.reachable() {
		if known {
			return unanswered()
		}
		return s.forward(h, question, q)
	}
	s.about(home.Server)
	unsure := !known && !s.placedElsewhere(name) && !s.quietNow()

	switch question.Type {
	case dnsmessage.TypeAAAA: // a name not known: placed by its IPv4 question, asked here
		if unsure {
			if out, err := s.ask(home, aQuestion(question.Name), false); err == nil && s.sort(home, name, out) == atHome {
				return reply(h, question, dnsmessage.RCodeSuccess)
			}
		}
		return s.forward(h, question, q)
	case dnsmessage.TypeA:
		if !known && !unsure {
			return s.forward(h, question, q)
		}
		out, err := s.ask(home, q, known)
		if err != nil {
			if known {
				return unanswered()
			}
			return s.forward(h, question, q)
		}
		switch s.sort(home, name, out) {
		case atHome:
			return out
		case unclear:
			if known {
				return unanswered()
			}
		}
		return s.forward(h, question, q)
	}
	if !known { // any other question about a name not placed at home
		return s.forward(h, question, q)
	}
	out, err := s.ask(home, q, true)
	if err != nil {
		return unanswered()
	}
	return out
}

// forward asks the Wi-Fi's servers, the first that answers; SERVFAIL when none does.
func (s *Server) forward(h dnsmessage.Header, question dnsmessage.Question, q []byte) []byte {
	if s.Upstream != nil {
		for _, up := range s.Upstream() {
			ctx, cancel := context.WithTimeout(context.Background(), s.wait())
			var d net.Dialer
			out, err := exchange(ctx, d.DialContext, up, q)
			cancel()
			if err == nil {
				return out
			}
		}
	}
	return reply(h, question, dnsmessage.RCodeServerFailure)
}

// ask asks the home server q, a known home name's question twice as long as another's, and notes whether
// it answered.
func (s *Server) ask(home Home, q []byte, known bool) ([]byte, error) {
	wait := s.wait()
	if known {
		wait *= 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	out, err := exchange(ctx, home.Dial, home.Server, q)
	s.mu.Lock()
	if err != nil {
		s.quiet = time.Now().Add(quietFor)
	} else {
		s.quiet = time.Time{}
	}
	s.mu.Unlock()
	if s.Health != nil {
		s.Health(home.Server, err == nil)
	}
	return out, err
}

// placement is where the home server's answer puts a name.
type placement int

const (
	unclear   placement = iota // no answer to go by (SERVFAIL, REFUSED)
	atHome                     // an address on the home network
	elsewhere                  // none there, or no such name
)

// sort reads the home server's answer to a name's IPv4 question: at home, the addresses there are
// reported; elsewhere, the name goes to the Wi-Fi's servers for a while, and is known no more.
func (s *Server) sort(home Home, name string, out []byte) placement {
	rcode, addrs, ttl, ok := inspect(out)
	if !ok || rcode != dnsmessage.RCodeSuccess && rcode != dnsmessage.RCodeNameError {
		return unclear
	}
	var in []netip.Addr
	for _, a := range addrs {
		if home.Inside(a) {
			in = append(in, a)
		}
	}
	if len(in) > 0 && (s.Learn == nil || s.Learn(name, in)) {
		return atHome
	}
	if s.Unlearn != nil && s.Known != nil && len(s.Known(name)) > 0 {
		s.Unlearn(name)
	}
	if len(addrs) == 0 {
		ttl = elsewhereNone
	}
	s.mu.Lock()
	if len(s.elsewhere) >= elsewhereCap {
		now := time.Now()
		for n, until := range s.elsewhere {
			if now.After(until) {
				delete(s.elsewhere, n)
			}
		}
		if len(s.elsewhere) >= elsewhereCap {
			s.elsewhere = nil
		}
	}
	if s.elsewhere == nil {
		s.elsewhere = map[string]time.Time{}
	}
	s.elsewhere[name] = time.Now().Add(min(max(ttl, elsewhereMin), elsewhereMax))
	s.mu.Unlock()
	return elsewhere
}

// about starts afresh what's remembered when the home server changes.
func (s *Server) about(server netip.AddrPort) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.server != server {
		s.server, s.elsewhere, s.quiet = server, nil, time.Time{}
	}
}

func (s *Server) placedElsewhere(name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return time.Now().Before(s.elsewhere[name])
}

func (s *Server) quietNow() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return time.Now().Before(s.quiet)
}

// aQuestion is a question of our own for name's IPv4 addresses.
func aQuestion(name dnsmessage.Name) []byte {
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: uint16(rand.Uint32()), RecursionDesired: true})
	b.StartQuestions()
	b.Question(dnsmessage.Question{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET})
	out, _ := b.Finish()
	return out
}

// Probe asks server a question every name server answers itself (the name of 127.0.0.1) and reports
// whether it answered as one: any reply but a refusal counts.
func Probe(ctx context.Context, dial Dialer, server netip.AddrPort) bool {
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: uint16(rand.Uint32()), RecursionDesired: true})
	b.StartQuestions()
	b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName("1.0.0.127.in-addr.arpa."), Type: dnsmessage.TypePTR,
		Class: dnsmessage.ClassINET})
	q, err := b.Finish()
	if err != nil {
		return false
	}
	out, err := exchange(ctx, dial, server, q)
	if err != nil {
		return false
	}
	rcode, _, _, ok := inspect(out)
	return ok && rcode != dnsmessage.RCodeRefused && rcode != dnsmessage.RCodeNotImplemented &&
		rcode != dnsmessage.RCodeFormatError
}

var errNoAnswer = errors.New("dnsfwd: no answer")

// resend is how long a UDP question waits before it is sent again: a datagram can be lost, the first
// through the tunnel while it shakes hands among them.
const resend = time.Second

// exchange asks server q over UDP (again each resend while nothing comes back, until ctx's deadline),
// over TCP when the answer came back cut short (TC), and returns the answer with q's ID.
func exchange(ctx context.Context, dial Dialer, server netip.AddrPort, q []byte) ([]byte, error) {
	deadline, _ := ctx.Deadline()
	c, err := dial(ctx, "udp", server.String())
	if err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	var n int
	for {
		if _, err = c.Write(q); err != nil {
			break
		}
		wait := time.Now().Add(resend)
		if deadline.Before(wait) {
			wait = deadline
		}
		c.SetReadDeadline(wait)
		for {
			if n, err = c.Read(buf); err != nil || n >= 3 && buf[0] == q[0] && buf[1] == q[1] {
				break
			}
		}
		var ne net.Error
		if err == nil || !errors.As(err, &ne) || !ne.Timeout() || !time.Now().Before(deadline) {
			break
		}
	}
	c.Close()
	if err != nil {
		return nil, err
	}
	if buf[2]&0x02 == 0 { // TC clear: the whole answer
		return buf[:n], nil
	}
	t, err := dial(ctx, "tcp", server.String())
	if err != nil {
		return nil, err
	}
	defer t.Close()
	t.SetDeadline(deadline)
	if _, err := t.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...)); err != nil {
		return nil, err
	}
	out, err := readTCP(t)
	if err != nil || len(out) < 2 || out[0] != q[0] || out[1] != q[1] {
		return nil, errNoAnswer
	}
	return out, nil
}

// inspect reads an answer: its rcode, the IPv4 addresses among its records (a CNAME's target's too), and
// the shortest TTL among them.
func inspect(msg []byte) (rcode dnsmessage.RCode, addrs []netip.Addr, ttl time.Duration, ok bool) {
	var p dnsmessage.Parser
	h, err := p.Start(msg)
	if err != nil {
		return 0, nil, 0, false
	}
	if err := p.SkipAllQuestions(); err != nil {
		return 0, nil, 0, false
	}
	var least uint32
	for {
		rh, err := p.AnswerHeader()
		if err != nil {
			break
		}
		if rh.Type != dnsmessage.TypeA {
			p.SkipAnswer()
			continue
		}
		r, err := p.AResource()
		if err != nil {
			break
		}
		addrs = append(addrs, netip.AddrFrom4(r.A))
		if len(addrs) == 1 || rh.TTL < least {
			least = rh.TTL
		}
	}
	return h.RCode, addrs, time.Duration(least) * time.Second, true
}

// staleTTL is the TTL of an answer from the addresses the home server gave last: short, so the next
// question goes to it again.
const staleTTL = 30

// stale is the answer to a known home name's question while the home server can't give one: its last
// IPv4 addresses for an IPv4 question, no records (NODATA) for any other.
func stale(h dnsmessage.Header, q dnsmessage.Question, addrs []netip.Addr) []byte {
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true, RecursionDesired: h.RecursionDesired,
		RecursionAvailable: true})
	b.StartQuestions()
	b.Question(q)
	if q.Type == dnsmessage.TypeA {
		b.StartAnswers()
		for _, a := range addrs {
			if a.Is4() {
				b.AResource(dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: staleTTL},
					dnsmessage.AResource{A: a.As4()})
			}
		}
	}
	out, err := b.Finish()
	if err != nil {
		return nil
	}
	return out
}

// reply is an answer with no records: rcode, or none found.
func reply(h dnsmessage.Header, q dnsmessage.Question, rcode dnsmessage.RCode) []byte {
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true, RecursionDesired: h.RecursionDesired,
		RecursionAvailable: true, RCode: rcode})
	b.StartQuestions()
	b.Question(q)
	out, err := b.Finish()
	if err != nil {
		return nil
	}
	return out
}
