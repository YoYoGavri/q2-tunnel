package app

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"q2-tunnel/internal/conf"
	"q2-tunnel/internal/homenet"
	"q2-tunnel/internal/relay"
	"q2-tunnel/internal/settings"
	"q2-tunnel/internal/store"
	"q2-tunnel/internal/tunnel"
)

// log is the order things were done in, across the fakes.
type log struct {
	mu    sync.Mutex
	lines []string
}

func (l *log) add(s string) { l.mu.Lock(); l.lines = append(l.lines, s); l.mu.Unlock() }
func (l *log) take() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := l.lines
	l.lines = nil
	return out
}

type fakeTun struct {
	log        *log
	cfg        *conf.Config
	mtu        int // as Configure was last given it
	configures int
	up         bool
	st         tunnel.Status
	reach      map[string]bool // what Dial reaches
	dialed     []string
	mu         sync.Mutex
}

func (f *fakeTun) Configure(_ context.Context, c *conf.Config, mtu int) error {
	f.cfg, f.mtu = c, mtu
	f.configures++
	return nil
}
func (f *fakeTun) SetUp(_ context.Context, up bool) error {
	if up != f.up {
		f.log.add(map[bool]string{true: "tunnel up", false: "tunnel down"}[up])
	}
	f.up = up
	return nil
}
func (f *fakeTun) Status() tunnel.Status { s := f.st; s.Up = f.up; return s }
func (f *fakeTun) Dial(_ context.Context, _, addr string) (net.Conn, error) {
	f.mu.Lock()
	f.dialed = append(f.dialed, addr)
	ok := f.reach[addr]
	f.mu.Unlock()
	if !ok || !f.up {
		return nil, errors.New("no answer")
	}
	a, b := net.Pipe()
	b.Close()
	return a, nil
}
func (f *fakeTun) Maintain(context.Context) {}
func (f *fakeTun) Close()                   { f.up = false }

type fakeLoop struct {
	log  *log
	have []netip.Addr
}

func (f *fakeLoop) Sync(want []netip.Addr) error {
	if addrs(want) != addrs(f.have) {
		f.log.add("lo " + strings.ReplaceAll(addrs(want), ",", " "))
	}
	f.have = want
	return nil
}
func (f *fakeLoop) CleanupStale() error { return nil }
func (f *fakeLoop) Close() error        { return f.Sync(nil) }

func addrs(as []netip.Addr) string {
	var s []string
	for _, a := range as {
		s = append(s, a.String())
	}
	return strings.Join(s, ",")
}

type fakeRelay struct{ targets []relay.Target }

func (f *fakeRelay) Sync(t []relay.Target) map[netip.AddrPort]error { f.targets = t; return nil }
func (f *fakeRelay) Close()                                         { f.targets = nil }

type fakeARP struct {
	log *log
	on  bool
}

func (f *fakeARP) Set(on bool) error {
	if on != f.on {
		f.log.add(map[bool]string{true: "arp on", false: "arp off"}[on])
	}
	f.on = on
	return nil
}
func (f *fakeARP) Recover() error { return nil }

// keys made up for the tests
const cfgText = "[Interface]\nPrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\nAddress = 10.8.0.2/24\n" +
	"[Peer]\nPublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=\nEndpoint = home.example.org:51820\n" +
	"AllowedIPs = 10.8.0.1/32, 192.168.1.0/24\n"

var (
	cafe = homenet.Here{Network: homenet.Network{SSID: "Cafe", Gateway: "11:22:33:44:55:66"},
		GatewayIP: netip.MustParseAddr("192.168.1.1"), Own: []netip.Addr{netip.MustParseAddr("192.168.1.77")}}
	home = homenet.Here{Network: homenet.Network{SSID: "Home", Gateway: "aa:bb:cc:dd:ee:ff"},
		GatewayIP: netip.MustParseAddr("192.168.1.1"), Own: []netip.Addr{netip.MustParseAddr("192.168.1.30")}}
)

type rig struct {
	*App
	log   *log
	tun   *fakeTun
	loop  *fakeLoop
	relay *fakeRelay
	arp   *fakeARP
	here  homenet.Here
	root  string
}

// newRig is the app on a card (root, with .tunnel), the config file in its top folder when withConf.
func newRig(t *testing.T, withConf bool) *rig {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, ".tunnel")
	os.MkdirAll(dir, 0o755)
	l := &log{}
	r := &rig{log: l, tun: &fakeTun{log: l, reach: map[string]bool{}}, loop: &fakeLoop{log: l}, relay: &fakeRelay{},
		arp: &fakeARP{log: l}, here: cafe, root: root}
	r.App = &App{Tun: r.tun, Loop: r.loop, Relay: r.relay, ARP: r.arp, Here: func() homenet.Here { return r.here },
		Store: store.Store{Keys: filepath.Join(t.TempDir(), "keys"), Card: dir}, Dir: dir,
		StatePath: filepath.Join(t.TempDir(), "q2-tunnel.state"), Logf: t.Logf}
	if withConf {
		os.WriteFile(filepath.Join(root, "peer1.conf"), []byte(cfgText), 0o644)
		if _, err := r.Import("peer1.conf"); err != nil {
			t.Fatal(err)
		}
		r.log.take()
	}
	return r
}

func (r *rig) state(t *testing.T) string {
	t.Helper()
	b, _ := os.ReadFile(r.StatePath)
	return string(b)
}

func TestNotSetUp(t *testing.T) {
	r := newRig(t, false)
	r.Reconcile()
	if v := r.View(); v.Mode != NotSetUp || r.tun.up || len(r.loop.have) != 0 || r.state(t) != "" {
		t.Fatalf("view %+v, state %q", v, r.state(t))
	}
}

// Away: the config's own host and the page's are claimed, the guard first; the café router's address
// and one the tunnel doesn't carry are skipped with their reasons; each claimed address listens on
// every port; the icon is greyed until a handshake.
func TestAway(t *testing.T) {
	r := newRig(t, false)
	settings.Save(r.Dir, settings.Settings{Hosts: []netip.Addr{
		netip.MustParseAddr("192.168.1.50"), netip.MustParseAddr("192.168.1.1"), netip.MustParseAddr("172.16.0.5")}})
	os.WriteFile(filepath.Join(r.root, "peer1.conf"), []byte(cfgText), 0o644)
	if _, err := r.Import("peer1.conf"); err != nil {
		t.Fatal(err)
	}
	if got := r.log.take(); !reflect.DeepEqual(got, []string{"arp on", "lo 10.8.0.1 192.168.1.50", "tunnel up"}) {
		t.Fatalf("order %q", got)
	}
	v := r.View()
	if v.Mode != Away || !reflect.DeepEqual(v.Claimed, []netip.Addr{netip.MustParseAddr("10.8.0.1"), netip.MustParseAddr("192.168.1.50")}) {
		t.Fatalf("view %+v", v)
	}
	want := []Skip{{Addr: netip.MustParseAddr("192.168.1.1"), Why: "This Wi-Fi's router has the same address"},
		{Addr: netip.MustParseAddr("172.16.0.5"), Why: "Not in the tunnel config's AllowedIPs"}}
	if !reflect.DeepEqual(v.Skipped, want) {
		t.Fatalf("skipped %+v", v.Skipped)
	}
	if len(r.relay.targets) != 2*len(settings.DefaultPorts) {
		t.Fatalf("targets %v", r.relay.targets)
	}
	if t0 := r.relay.targets[0]; t0.Listen != t0.Dial || t0.Listen != netip.MustParseAddrPort("10.8.0.1:80") {
		t.Fatalf("target %+v", t0)
	}
	if r.state(t) != "bar=off\n" {
		t.Fatalf("state %q", r.state(t))
	}
	r.tun.st.LastHandshake = time.Now()
	r.Reconcile()
	if r.state(t) != "bar=on\n" {
		t.Fatalf("state %q", r.state(t))
	}
}

// Home: saved as home, the tunnel goes down and the addresses come off lo, the guard last, and nothing
// is shown in the status bar. Leaving home claims them again.
func TestHomeThenAway(t *testing.T) {
	r := newRig(t, true)
	r.Reconcile()
	r.log.take()
	r.here = home
	if _, err := r.AddHome(); err != nil {
		t.Fatal(err)
	}
	if got := r.log.take(); !reflect.DeepEqual(got, []string{"lo ", "arp off", "tunnel down"}) {
		t.Fatalf("order %q", got)
	}
	if v := r.View(); v.Mode != Home || len(r.relay.targets) != 0 || r.state(t) != "" {
		t.Fatalf("view %+v state %q", v, r.state(t))
	}
	if msg, _ := r.AddHome(); msg != "Already a home Wi-Fi" {
		t.Fatalf("again: %q", msg)
	}
	r.here = cafe
	r.Reconcile()
	if v := r.View(); v.Mode != Away || len(v.Claimed) != 1 {
		t.Fatalf("away again: %+v", v)
	}
}

// A Wi-Fi with the home's name but another router is not home: a café can call itself anything.
func TestSameNameIsNotHome(t *testing.T) {
	r := newRig(t, true)
	r.here = home
	r.AddHome()
	r.here = homenet.Here{Network: homenet.Network{SSID: "Home", Gateway: "66:66:66:66:66:66"}, GatewayIP: home.GatewayIP}
	r.Reconcile()
	if v := r.View(); v.Mode != Away {
		t.Fatalf("mode %v", v.Mode)
	}
}

func TestAddHomeNeedsTheRouter(t *testing.T) {
	r := newRig(t, true)
	r.here = homenet.Here{Network: homenet.Network{SSID: "Home"}}
	if _, err := r.AddHome(); err == nil {
		t.Fatal("a home saved without its router's MAC")
	}
}

func TestOff(t *testing.T) {
	r := newRig(t, true)
	r.Reconcile()
	r.log.take()
	if err := r.SetOn(false); err != nil {
		t.Fatal(err)
	}
	if v := r.View(); v.Mode != Off || r.tun.up || len(r.loop.have) != 0 || r.arp.on || r.state(t) != "" {
		t.Fatalf("view %+v", v)
	}
}

func TestAddHost(t *testing.T) {
	r := newRig(t, true)
	r.Reconcile()
	if msg, err := r.AddHost(" 192.168.1.50 "); err != nil || msg != "Added 192.168.1.50" {
		t.Fatalf("%q %v", msg, err)
	}
	if msg, _ := r.AddHost("192.168.1.50"); msg != "192.168.1.50 is already there" {
		t.Fatalf("%q", msg)
	}
	if msg, _ := r.AddHost("172.16.0.5"); !strings.Contains(msg, "doesn't carry it") {
		t.Fatalf("%q", msg)
	}
	for _, bad := range []string{"jellyfin.lan", "127.0.0.1", "fd00::1"} {
		if _, err := r.AddHost(bad); err == nil {
			t.Fatalf("%s added", bad)
		}
	}
	if err := r.RemoveHost(netip.MustParseAddr("192.168.1.50")); err != nil {
		t.Fatal(err)
	}
	if s := settings.Load(r.Dir); len(s.Hosts) != 1 {
		t.Fatalf("hosts %v", s.Hosts)
	}
}

func TestImportAndForget(t *testing.T) {
	r := newRig(t, true)
	if _, err := os.Stat(filepath.Join(r.root, "peer1.conf")); err == nil {
		t.Fatal("the card's copy outlived the import")
	}
	if v := r.View(); v.Config == nil || v.Where != store.Internal || r.tun.cfg == nil {
		t.Fatalf("view %+v", v)
	}
	if _, err := r.Import("../secret.conf"); err == nil {
		t.Fatal("a path outside the card's top folder was taken")
	}
	if err := r.Forget(); err != nil {
		t.Fatal(err)
	}
	if v := r.View(); v.Config != nil || v.Mode != NotSetUp || r.tun.cfg != nil {
		t.Fatalf("view %+v", v)
	}
}

// Check Connection tries every address on every port and says which answered: 443 answering doesn't
// hide 8687 not answering, as a single "reached" did.
func TestCheck(t *testing.T) {
	r := newRig(t, true)
	settings.Save(r.Dir, settings.Settings{Ports: []uint16{8687}})
	r.Reconcile()
	r.tun.reach["10.8.0.1:443"] = true
	probes, msg := r.Check(context.Background())
	if msg != "Through the tunnel" || len(probes) != len(settings.DefaultPorts)+1 {
		t.Fatalf("%q, %d probes", msg, len(probes))
	}
	for _, p := range probes {
		if p.OK != (p.AddrPort.String() == "10.8.0.1:443") {
			t.Fatalf("%v answered %v", p.AddrPort, p.OK)
		}
	}
	if probes[0].AddrPort.String() != "10.8.0.1:80" || probes[len(probes)-1].AddrPort.String() != "10.8.0.1:32400" {
		t.Fatalf("not by port: %v ... %v", probes[0].AddrPort, probes[len(probes)-1].AddrPort)
	}
	r.tun.reach = map[string]bool{}
	if _, msg := r.Check(context.Background()); !strings.HasPrefix(msg, "No answer from your home server") {
		t.Fatalf("%q", msg)
	}
	r.tun.st.ResolveErr = "can't look up home.example.org"
	if _, msg := r.Check(context.Background()); msg != "Can't find your home server: can't look up home.example.org" {
		t.Fatalf("%q", msg)
	}
	r.SetOn(false)
	if probes, msg := r.Check(context.Background()); msg != "Home Tunnel is off" || probes != nil {
		t.Fatalf("%q", msg)
	}
}

func TestKeepWifiOn(t *testing.T) {
	r := newRig(t, true)
	now := time.Now()
	r.Now = func() time.Time { return now }
	if err := r.SetWifiHold("30m"); err != nil {
		t.Fatal(err)
	}
	if r.state(t) != "bar=off\nhold=1\nwifi_hold=1\n" {
		t.Fatalf("state %q", r.state(t))
	}
	now = now.Add(31 * time.Minute)
	r.Reconcile()
	if r.state(t) != "bar=off\n" {
		t.Fatalf("after 30 min: %q", r.state(t))
	}
	r.SetWifiHold("always")
	if m, _ := r.WifiHoldStatus(); m != "always" || settings.Load(r.Dir).WifiHold != "always" {
		t.Fatal("always not kept")
	}
}

// A stop undoes everything: the listeners, lo, the guard, the tunnel and the status file.
func TestRunUndoesAtStop(t *testing.T) {
	r := newRig(t, true)
	r.Every = time.Hour
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan error)
	go func() { done <- r.Run(ctx) }()
	for i := 0; r.View().Mode != Away; i++ {
		if i > 200 {
			t.Fatal("never away")
		}
		time.Sleep(10 * time.Millisecond)
	}
	stop()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if r.tun.up || len(r.loop.have) != 0 || r.arp.on || r.relay.targets != nil {
		t.Fatalf("left: tun %v lo %v arp %v relay %v", r.tun.up, r.loop.have, r.arp.on, r.relay.targets)
	}
	if _, err := os.Stat(r.StatePath); err == nil {
		t.Fatal("the status file outlived the app")
	}
}

// Settings → Packet Size: Automatic is the config's size (1280 here, the file naming none), a chosen one
// goes to the tunnel at once, and an unchanged one doesn't start it again.
func TestPacketSize(t *testing.T) {
	r := newRig(t, true)
	r.Reconcile()
	if r.tun.mtu != 0 || r.View().MTU != 1280 {
		t.Fatalf("automatic: tunnel %d, view %d", r.tun.mtu, r.View().MTU)
	}
	n := r.tun.configures
	if err := r.SetMTU(1200); err != nil {
		t.Fatal(err)
	}
	if r.tun.mtu != 1200 || r.tun.configures != n+1 || r.View().MTU != 1200 {
		t.Fatalf("1200: tunnel %d after %d configures, view %d", r.tun.mtu, r.tun.configures-n, r.View().MTU)
	}
	r.Reconcile()
	if r.tun.configures != n+1 {
		t.Fatal("the tunnel started again with nothing changed")
	}
	if err := r.SetMTU(9000); err == nil || r.tun.mtu != 1200 {
		t.Fatalf("9000 taken: %v", err)
	}
	r.SetMTU(0)
	if r.tun.mtu != 0 || r.View().MTU != 1280 {
		t.Fatalf("back to automatic: tunnel %d, view %d", r.tun.mtu, r.View().MTU)
	}
}

// At a start, the addresses go on lo before the network is read in full or the tunnel is up: an app
// that connects in those seconds fails rather than reach a stranger's device with that address. At home
// the full read takes them off again, the tunnel never up.
func TestStartClaimsFirst(t *testing.T) {
	r := newRig(t, true)
	r.here = home
	r.AddHome()
	r.log.take()
	r.Every = time.Hour
	quick := homenet.Here{GatewayIP: home.GatewayIP, Own: home.Own}
	r.Quick = func() homenet.Here { return quick }
	r.Here = func() homenet.Here {
		if len(r.loop.have) == 0 {
			t.Error("the network was read in full before the addresses were claimed")
		}
		return home
	}
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan error)
	go func() { done <- r.Run(ctx) }()
	for i := 0; r.View().Mode != Home; i++ {
		if i > 200 {
			t.Fatal("never home")
		}
		time.Sleep(10 * time.Millisecond)
	}
	stop()
	<-done
	if got := r.log.take(); !reflect.DeepEqual(got, []string{"arp on", "lo 10.8.0.1", "lo ", "arp off"}) {
		t.Fatalf("order %q", got)
	}
}
