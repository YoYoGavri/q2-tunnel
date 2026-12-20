package relay

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"syscall"
	"testing"
	"time"
)

// echo is a server that echoes each line, and says "bye" when its client half-closes.
func echo(t *testing.T) netip.AddrPort {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				r := bufio.NewReader(c)
				for {
					line, err := r.ReadString('\n')
					if err == io.EOF {
						c.Write([]byte("bye\n"))
						return
					}
					if err != nil {
						return
					}
					c.Write([]byte(line))
				}
			}()
		}
	}()
	return netip.MustParseAddrPort(l.Addr().String())
}

func freePort(t *testing.T) netip.AddrPort {
	t.Helper()
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	defer l.Close()
	return netip.MustParseAddrPort(l.Addr().String())
}

func dialer(ctx context.Context, network, addr string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, network, addr)
}

func TestRelayEchoes(t *testing.T) {
	r := &Relay{Dial: dialer}
	defer r.Close()
	srv, local := echo(t), freePort(t)
	if errs := r.Sync([]Target{{Listen: local, Dial: srv}}); len(errs) != 0 {
		t.Fatal(errs)
	}
	c, err := net.Dial("tcp", local.String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Write([]byte("hello\n"))
	line, _ := bufio.NewReader(c).ReadString('\n')
	if line != "hello\n" {
		t.Fatalf("got %q", line)
	}
}

func TestHalfClose(t *testing.T) {
	r := &Relay{Dial: dialer}
	defer r.Close()
	srv, local := echo(t), freePort(t)
	r.Sync([]Target{{Listen: local, Dial: srv}})
	c, _ := net.Dial("tcp", local.String())
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	c.Write([]byte("a\n"))
	c.(*net.TCPConn).CloseWrite()
	b, _ := io.ReadAll(c)
	if string(b) != "a\nbye\n" {
		t.Fatalf("got %q", b)
	}
}

func TestSyncClosesRemoved(t *testing.T) {
	r := &Relay{Dial: dialer}
	defer r.Close()
	srv, local := echo(t), freePort(t)
	r.Sync([]Target{{Listen: local, Dial: srv}})
	open, err := net.Dial("tcp", local.String())
	if err != nil {
		t.Fatal(err)
	}
	defer open.Close()
	open.Write([]byte("x\n"))
	bufio.NewReader(open).ReadString('\n')
	r.Sync(nil)
	if _, err := net.DialTimeout("tcp", local.String(), time.Second); err == nil {
		t.Fatal("still listening")
	}
	open.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := open.Read(make([]byte, 8)); err == nil || os.IsTimeout(err) {
		t.Fatalf("an open connection outlived its listener: %v", err)
	}
}

func TestSyncChangesTarget(t *testing.T) {
	r := &Relay{Dial: dialer}
	defer r.Close()
	srv1, srv2, local := echo(t), echo(t), freePort(t)
	r.Sync([]Target{{Listen: local, Dial: srv1}})
	var dialed []string
	r.Dial = func(ctx context.Context, n, a string) (net.Conn, error) {
		dialed = append(dialed, a)
		return dialer(ctx, n, a)
	}
	r.Sync([]Target{{Listen: local, Dial: srv2}})
	c, _ := net.Dial("tcp", local.String())
	c.Write([]byte("z\n"))
	bufio.NewReader(c).ReadString('\n')
	c.Close()
	if len(dialed) != 1 || dialed[0] != srv2.String() {
		t.Fatalf("dialed %v", dialed)
	}
}

func TestBindFailureReported(t *testing.T) {
	r := &Relay{Dial: dialer}
	defer r.Close()
	taken, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Close()
	busy := netip.MustParseAddrPort(taken.Addr().String())
	srv, ok := echo(t), freePort(t)
	errs := r.Sync([]Target{{Listen: busy, Dial: srv}, {Listen: ok, Dial: srv}})
	if errs[busy] == nil || errs[ok] != nil || len(errs) != 1 {
		t.Fatalf("errs %v", errs)
	}
	c, err := net.Dial("tcp", ok.String())
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	// the port freed later: the next Sync takes it
	taken.Close()
	if errs := r.Sync([]Target{{Listen: busy, Dial: srv}, {Listen: ok, Dial: srv}}); len(errs) != 0 {
		t.Fatalf("errs %v", errs)
	}
}

func TestDialFailureClosesFast(t *testing.T) {
	r := &Relay{Dial: func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("no route") }}
	defer r.Close()
	var local netip.AddrPort
	for i := 0; ; i++ { // a port found free can be taken again before the relay listens on it
		local = freePort(t)
		if errs := r.Sync([]Target{{Listen: local, Dial: netip.MustParseAddrPort("100.101.1.2:443")}}); len(errs) == 0 {
			break
		} else if i == 4 {
			t.Fatalf("errs %v", errs)
		}
	}
	t0 := time.Now()
	c, err := net.Dial("tcp", local.String())
	if errors.Is(err, syscall.ECONNRESET) { // closed before the connect had even returned (Linux)
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	_, err = c.Read(make([]byte, 1))
	if err == nil || os.IsTimeout(err) || time.Since(t0) > time.Second {
		t.Fatalf("%v after %v", err, time.Since(t0))
	}
}

// A connection from the network, not from the Q2 itself (a device on the same Wi-Fi routing a home
// address through it), is closed without reaching the tunnel.
func TestOnlyTheQ2ItselfIsRelayed(t *testing.T) {
	dialed := make(chan string, 1)
	r := &Relay{
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dialed <- addr
			return dialer(ctx, network, addr)
		},
		Own: func(netip.Addr) bool { return false },
	}
	defer r.Close()
	srv, local := echo(t), freePort(t)
	if errs := r.Sync([]Target{{Listen: local, Dial: srv}}); len(errs) != 0 {
		t.Fatal(errs)
	}
	c, err := net.Dial("tcp", local.String())
	switch {
	case errors.Is(err, syscall.ECONNRESET): // reset before the connect had even returned (Linux)
	case err != nil:
		t.Fatal(err)
	default:
		defer c.Close()
		c.SetDeadline(time.Now().Add(2 * time.Second))
		c.Write([]byte("hello\n"))
		if line, err := bufio.NewReader(c).ReadString('\n'); err == nil {
			t.Fatalf("relayed %q", line)
		} else if errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatal("left open")
		}
	}
	select {
	case addr := <-dialed:
		t.Fatalf("dialed %s", addr)
	default:
	}
}

// The Q2's own addresses: loopback and every address on its interfaces (the home addresses on lo, its
// Wi-Fi address); nothing else.
func TestOwnAddr(t *testing.T) {
	if !ownAddr(netip.MustParseAddr("127.0.0.1")) {
		t.Error("127.0.0.1 not own")
	}
	if ownAddr(netip.MustParseAddr("192.0.2.1")) {
		t.Error("192.0.2.1 (TEST-NET-1) own")
	}
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil && !ownAddr(p.Addr()) {
			t.Errorf("%s, an interface's, not own", p.Addr())
		}
	}
}

// Past MaxConns at once, a connection is reset rather than carried: a program opening connections
// without end can't take what the Q2 has of memory.
func TestAtMostMaxConns(t *testing.T) {
	defer func(n int32) { MaxConns = n }(MaxConns)
	MaxConns = 1
	r := &Relay{Dial: dialer}
	defer r.Close()
	srv, local := echo(t), freePort(t)
	if errs := r.Sync([]Target{{Listen: local, Dial: srv}}); len(errs) != 0 {
		t.Fatal(errs)
	}
	first, err := net.Dial("tcp", local.String())
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	first.Write([]byte("one\n"))
	if line, err := bufio.NewReader(first).ReadString('\n'); err != nil || line != "one\n" {
		t.Fatalf("%q %v", line, err)
	}
	second, err := net.Dial("tcp", local.String())
	if err == nil {
		defer second.Close()
		second.SetDeadline(time.Now().Add(2 * time.Second))
		second.Write([]byte("two\n"))
		if line, err := bufio.NewReader(second).ReadString('\n'); err == nil {
			t.Fatalf("carried past the cap: %q", line)
		} else if errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatal("left open past the cap")
		}
	}
}
