// Package tunnel runs the encrypted tunnel to the home server in this process: wireguard-go's device
// over its userspace network stack (tun/netstack, gVisor's), as the Q2's kernel has no TUN. Programs on
// the Q2 reach it through internal/relay, whose connections Dial opens inside the tunnel.
//
// The tunnel is up while its device exists: SetUp(true) makes one (netstack brings it up at once) and
// SetUp(false) closes it, with its UDP socket, so nothing is sent while the Q2 is at home.
package tunnel

import (
	"bufio"
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"q2-tunnel/internal/conf"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

// Status is what the page shows of the tunnel.
type Status struct {
	Up            bool
	LastHandshake time.Time // the latest with any peer; zero before the first
	Rx, Tx        uint64    // bytes through the tunnel since it came up
	Endpoint      string    // the home server's address as looked up, "" before that
	ResolveErr    string    // why the home server's name couldn't be looked up, "" when it could
}

// Fresh is whether the last handshake is recent enough that the tunnel works now: WireGuard does one
// every two minutes while there is traffic, and gives a session up after three.
func (s Status) Fresh(now time.Time) bool {
	return !s.LastHandshake.IsZero() && now.Sub(s.LastHandshake) < 3*time.Minute
}

// ErrDown is Dial's error while the tunnel is down.
var ErrDown = errors.New("the tunnel isn't up")

// Re-resolving: a name whose last handshake is staleAfter old is looked up again (a home address that
// changed, behind dynamic DNS), at most every resolveEvery; one not yet found, every retryEvery.
const (
	staleAfter   = 135 * time.Second
	resolveEvery = 2 * time.Minute
	retryEvery   = 10 * time.Second
	lookupFor    = 5 * time.Second
)

// Tunnel is the device and what it was made from.
type Tunnel struct {
	Logf    func(string, ...any)
	Resolve func(ctx context.Context, host string) ([]netip.Addr, error) // the Wi-Fi's DNS when nil
	Bind    func() conn.Bind                                             // conn.NewStdNetBind when nil
	Now     func() time.Time                                             // time.Now when nil

	mu         sync.Mutex
	cfg        *conf.Config
	mtu        int // the packet size it comes up with; 0 is the config's (conf.PacketSize)
	dev        *device.Device
	tnet       *netstack.Net
	eps        map[conf.Key]netip.AddrPort // each peer's endpoint as last looked up
	resolvedAt time.Time
	resolveErr string
}

func (t *Tunnel) logf(format string, args ...any) {
	if t.Logf != nil {
		t.Logf(format, args...)
	}
}

func (t *Tunnel) now() time.Time {
	if t.Now != nil {
		return t.Now()
	}
	return time.Now()
}

// Configure sets the config the tunnel comes up with, nil forgetting it, and its packet size (0: the
// config's own, conf.PacketSize). A tunnel that is up starts again with them.
func (t *Tunnel) Configure(ctx context.Context, c *conf.Config, mtu int) error {
	t.mu.Lock()
	wasUp := t.dev != nil
	t.mu.Unlock()
	t.down()
	t.mu.Lock()
	t.cfg, t.mtu = c, mtu
	t.mu.Unlock()
	if wasUp && c != nil {
		return t.SetUp(ctx, true)
	}
	return nil
}

// SetUp brings the tunnel up or down; asking for the state it is in does nothing.
func (t *Tunnel) SetUp(ctx context.Context, up bool) error {
	if !up {
		t.down()
		return nil
	}
	t.mu.Lock()
	c, want, running := t.cfg, t.mtu, t.dev != nil
	t.mu.Unlock()
	if running {
		return nil
	}
	if c == nil {
		return errors.New("no tunnel config")
	}
	mtu := want
	if mtu == 0 {
		mtu = c.PacketSize()
	}
	tdev, tnet, err := netstack.CreateNetTUN(c.LocalAddrs(), c.DNS, mtu)
	if err != nil {
		return err
	}
	bind := conn.NewStdNetBind
	if t.Bind != nil {
		bind = t.Bind
	}
	dev := device.NewDevice(tdev, bind(), &device.Logger{Verbosef: device.DiscardLogf,
		Errorf: func(format string, args ...any) { t.logf("tunnel: "+format, args...) }})
	if err := dev.IpcSet(c.UAPI()); err != nil {
		dev.Close()
		return err
	}
	t.mu.Lock()
	if t.dev != nil || t.cfg != c || t.mtu != want { // another SetUp won, or the config changed meanwhile
		t.mu.Unlock()
		dev.Close()
		return nil
	}
	t.dev, t.tnet, t.eps, t.resolvedAt, t.resolveErr = dev, tnet, map[conf.Key]netip.AddrPort{}, time.Time{}, ""
	t.mu.Unlock()
	t.resolve(ctx)
	t.logf("tunnel up")
	return nil
}

func (t *Tunnel) down() {
	t.mu.Lock()
	dev := t.dev
	t.dev, t.tnet, t.eps = nil, nil, nil
	t.mu.Unlock()
	if dev != nil {
		dev.Close()
		t.logf("tunnel down")
	}
}

// Close takes the tunnel down for good.
func (t *Tunnel) Close() { t.down() }

// Dial opens a connection inside the tunnel, to an address (no names: the relay dials addresses).
func (t *Tunnel) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	t.mu.Lock()
	tnet := t.tnet
	t.mu.Unlock()
	if tnet == nil {
		return nil, ErrDown
	}
	return tnet.DialContext(ctx, network, addr)
}

// resolve looks up each peer's endpoint and gives the device the ones that changed. It runs without the
// lock: a lookup can take seconds, and the page reads Status meanwhile.
func (t *Tunnel) resolve(ctx context.Context) {
	t.mu.Lock()
	c, dev := t.cfg, t.dev
	t.mu.Unlock()
	if c == nil || dev == nil {
		return
	}
	var problem string
	found := map[conf.Key]netip.AddrPort{}
	for _, p := range c.Peers {
		ep, err := t.lookup(ctx, p.Endpoint)
		if err != nil {
			problem = err.Error()
			continue
		}
		found[p.PublicKey] = ep
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.dev != dev { // taken down meanwhile
		return
	}
	t.resolvedAt, t.resolveErr = t.now(), problem
	for k, ep := range found {
		if t.eps[k] == ep {
			continue
		}
		if err := dev.IpcSet(conf.EndpointUAPI(k, ep)); err != nil {
			t.logf("tunnel: endpoint %v: %v", ep, err)
			continue
		}
		if old, ok := t.eps[k]; ok {
			t.logf("tunnel: home server moved from %v to %v", old, ep)
		}
		t.eps[k] = ep
	}
}

// lookup is host:port as an address: a name looked up (IPv4 first, as the Q2's Wi-Fi is), an address as
// it is.
func (t *Tunnel) lookup(ctx context.Context, endpoint string) (netip.AddrPort, error) {
	host, port, err := net.SplitHostPort(endpoint)
	if err != nil {
		return netip.AddrPort{}, err
	}
	p, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return netip.AddrPort{}, err
	}
	if a, err := netip.ParseAddr(host); err == nil {
		return netip.AddrPortFrom(a.Unmap(), uint16(p)), nil
	}
	ctx, cancel := context.WithTimeout(ctx, lookupFor)
	defer cancel()
	look := t.Resolve
	if look == nil {
		look = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}
	}
	addrs, err := look(ctx, host)
	if err != nil || len(addrs) == 0 {
		return netip.AddrPort{}, errors.New("can't look up " + host)
	}
	best := addrs[0].Unmap()
	for _, a := range addrs {
		if a.Unmap().Is4() {
			best = a.Unmap()
			break
		}
	}
	return netip.AddrPortFrom(best, uint16(p)), nil
}

// Maintain looks the home server's name up again while the tunnel is up: soon while it can't be found,
// and when the handshakes have stopped (the home address may have changed). It runs until ctx ends.
func (t *Tunnel) Maintain(ctx context.Context) {
	tick := time.NewTicker(retryEvery)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		if t.needsLookup() {
			t.resolve(ctx)
		}
	}
}

func (t *Tunnel) needsLookup() bool {
	t.mu.Lock()
	c, up, err, at := t.cfg, t.dev != nil, t.resolveErr, t.resolvedAt
	n := len(t.eps)
	t.mu.Unlock()
	if !up || c == nil {
		return false
	}
	if err != "" || n < len(c.Peers) {
		return true
	}
	named := false
	for _, p := range c.Peers {
		host, _, _ := net.SplitHostPort(p.Endpoint)
		if _, err := netip.ParseAddr(host); err != nil {
			named = true
		}
	}
	now := t.now()
	if !named || now.Sub(at) < resolveEvery {
		return false
	}
	st := t.Status()
	return st.LastHandshake.IsZero() && st.Tx > 0 || !st.LastHandshake.IsZero() && now.Sub(st.LastHandshake) > staleAfter
}

// Status reads the device's counters and handshake times.
func (t *Tunnel) Status() Status {
	t.mu.Lock()
	dev := t.dev
	s := Status{Up: dev != nil, ResolveErr: t.resolveErr}
	for _, ep := range t.eps {
		s.Endpoint = ep.String()
	}
	t.mu.Unlock()
	if dev == nil {
		return s
	}
	text, err := dev.IpcGet()
	if err != nil {
		return s
	}
	readStatus(text, &s)
	return s
}

// readStatus adds the device's own lines (IpcGet: key=value, a peer's after its public_key) to s.
func readStatus(text string, s *Status) {
	var sec, nsec int64
	flush := func() {
		if sec > 0 {
			if hs := time.Unix(sec, nsec); hs.After(s.LastHandshake) {
				s.LastHandshake = hs
			}
		}
		sec, nsec = 0, 0
	}
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), "=")
		if !ok {
			continue
		}
		switch k {
		case "public_key":
			flush()
		case "last_handshake_time_sec":
			sec, _ = strconv.ParseInt(v, 10, 64)
		case "last_handshake_time_nsec":
			nsec, _ = strconv.ParseInt(v, 10, 64)
		case "rx_bytes":
			n, _ := strconv.ParseUint(v, 10, 64)
			s.Rx += n
		case "tx_bytes":
			n, _ := strconv.ParseUint(v, 10, 64)
			s.Tx += n
		}
	}
	flush()
}
