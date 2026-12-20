package app

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"q2-tunnel/internal/conf"
	"q2-tunnel/internal/homenet"
	"q2-tunnel/internal/relay"
	"q2-tunnel/internal/settings"
	"q2-tunnel/internal/store"
	"q2-tunnel/internal/tunnel"
	"q2-tunnel/internal/vault"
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
	reach      map[string]bool   // what Dial reaches (a closed connection)
	route      map[string]string // what Dial reaches at another address (a fake server's)
	dialed     []string
	mu         sync.Mutex
}

func (f *fakeTun) Configure(_ context.Context, c *conf.Config, mtu int) error {
	f.cfg, f.mtu = c, mtu
	f.configures++
	return nil
}
func (f *fakeTun) SetUp(_ context.Context, up bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if up != f.up {
		f.log.add(map[bool]string{true: "tunnel up", false: "tunnel down"}[up])
	}
	f.up = up
	return nil
}
func (f *fakeTun) Status() tunnel.Status {
	f.mu.Lock()
	defer f.mu.Unlock()
	s := f.st
	s.Up = f.up
	return s
}
func (f *fakeTun) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	f.mu.Lock()
	f.dialed = append(f.dialed, addr)
	ok, up := f.reach[addr], f.up
	to, routed := f.route[addr]
	f.mu.Unlock()
	if routed && up {
		var d net.Dialer
		return d.DialContext(ctx, network, to)
	}
	if !ok || !up {
		return nil, errors.New("no answer")
	}
	a, b := net.Pipe()
	b.Close()
	return a, nil
}
func (f *fakeTun) Maintain(context.Context) {}
func (f *fakeTun) Close()                   { f.mu.Lock(); f.up = false; f.mu.Unlock() }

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
func (f *fakeLoop) Adopt() error { return nil }
func (f *fakeLoop) Close() error { return f.Sync(nil) }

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
	"AllowedIPs = 10.8.0.1/32, 192.168.1.0/24\nPersistentKeepalive = 25\n"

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
	var ended atomic.Bool
	r.App = &App{Tun: r.tun, Loop: r.loop, Relay: r.relay, ARP: r.arp, Here: func() homenet.Here { return r.here },
		Store: store.Store{Keys: filepath.Join(t.TempDir(), "keys"), Card: dir}, Dir: dir,
		StatePath: filepath.Join(t.TempDir(), "q2-tunnel.state"), Direct: direct,
		Logf: func(f string, args ...any) {
			if !ended.Load() {
				t.Logf(f, args...)
			}
		}}
	t.Cleanup(func() { // before the folders go: a look still under way ends, and nothing comes after it
		r.release()
		r.looks.Wait()
		ended.Store(true)
	})
	if withConf {
		os.WriteFile(filepath.Join(root, "peer1.conf"), []byte(cfgText), 0o644)
		if _, err := r.Import("peer1.conf"); err != nil {
			t.Fatal(err)
		}
		r.log.take()
	}
	return r
}

// direct is the rig's way to the home network at home: this machine's own loopback alone, so a test never
// sends anything to the network it runs on.
func direct(ctx context.Context, network, addr string) (net.Conn, error) {
	if !strings.HasPrefix(addr, "127.0.0.1:") {
		return nil, errors.New("no network in tests")
	}
	var d net.Dialer
	return d.DialContext(ctx, network, addr)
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

// Off takes the tunnel down and the status bar icon away; away from home the addresses stay blocked
// (TestOffAwayBlocks).
func TestOff(t *testing.T) {
	r := newRig(t, true)
	r.Reconcile()
	r.log.take()
	if err := r.SetOn(false); err != nil {
		t.Fatal(err)
	}
	if v := r.View(); v.Mode != Off || r.tun.up || r.state(t) != "" {
		t.Fatalf("view %+v", v)
	}
	if got := r.log.take(); !reflect.DeepEqual(got, []string{"tunnel down"}) {
		t.Fatalf("off away from home changed more than the tunnel: %q", got)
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
	if msg, err := r.Forget(); err != nil || msg != "Config forgotten" {
		t.Fatal(msg, err)
	}
	if v := r.View(); v.Config != nil || v.Mode != NotSetUp || r.tun.cfg != nil {
		t.Fatalf("view %+v", v)
	}
}

func TestCardRoot(t *testing.T) {
	card := filepath.Join(string(filepath.Separator)+"mnt", "mmc")
	for dir, want := range map[string]string{
		filepath.Join(card, ".tunnel"):               card,
		filepath.Join(card, ".q2", "apps", "tunnel"): card,
		filepath.Join(card, "apps", "tunnel"):        filepath.Join(card, "apps"),
		filepath.Join(card, "q2", "apps", "tunnel"):  filepath.Join(card, "q2", "apps"),
	} {
		if got := CardRoot(dir); got != want {
			t.Errorf("CardRoot(%s) = %s, want %s", dir, got, want)
		}
	}
}

// Q2 Pod (2.0.6 on) can move the app's folder into .q2/apps: Set Up still takes the .conf file from the
// card's top folder.
func TestImportFromAMovedFolder(t *testing.T) {
	r := newRig(t, false)
	moved := filepath.Join(r.root, ".q2", "apps", "tunnel")
	os.MkdirAll(filepath.Dir(moved), 0o755)
	if err := os.Rename(r.Dir, moved); err != nil {
		t.Fatal(err)
	}
	r.Dir, r.Store.Card = moved, moved
	os.WriteFile(filepath.Join(r.root, "peer1.conf"), []byte(cfgText), 0o644)
	if _, err := r.Import("peer1.conf"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(r.root, "peer1.conf")); err == nil {
		t.Fatal("the card's copy outlived the import")
	}
	if v := r.View(); v.Config == nil || v.Where != store.Internal || r.tun.cfg == nil {
		t.Fatalf("view %+v", v)
	}
}

// slowVault is Q2 Vault for the app's tests: away until it's back, then holding what was put.
type slowVault struct {
	mu     sync.Mutex
	away   bool
	sealed []byte
}

func (v *slowVault) Installed() bool { return true }
func (v *slowVault) Get() ([]byte, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	switch {
	case v.away:
		return nil, vault.ErrNoVault
	case v.sealed == nil:
		return nil, vault.ErrNone
	}
	return v.sealed, nil
}
func (v *slowVault) Put(b []byte) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.away {
		return vault.ErrNoVault
	}
	v.sealed = append([]byte(nil), b...)
	return nil
}
func (v *slowVault) Delete() error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.away {
		return vault.ErrNoVault
	}
	v.sealed = nil
	return nil
}

// Internal storage refusing the config, Vault seals it. At the next start, Vault not yet running, the app
// waits for it and takes the config as soon as it answers; Forget Config while Vault is away deletes its
// copy once it's back.
func TestConfigInVault(t *testing.T) {
	r := newRig(t, false)
	v := &slowVault{}
	r.Store.Vault = v
	os.MkdirAll(filepath.Dir(r.Store.Keys), 0o755)
	os.WriteFile(r.Store.Keys, []byte("not a folder"), 0o644) // internal storage refuses it
	os.WriteFile(filepath.Join(r.root, "peer1.conf"), []byte(cfgText), 0o644)
	if msg, err := r.Import("peer1.conf"); err != nil || msg != "Set up, sealed in Vault: peer1.conf deleted from the card" {
		t.Fatal(msg, err)
	}
	v.mu.Lock()
	v.away = true
	v.mu.Unlock()
	r.setConfig(nil, store.Nowhere, "") // a new start
	r.Every = 20 * time.Millisecond
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan error)
	go func() { done <- r.Run(ctx) }()
	waitFor(t, "waiting for Vault", func() bool { return r.View().ConfigErr == store.ErrWaiting.Error() })
	v.mu.Lock()
	v.away = false
	v.mu.Unlock()
	waitFor(t, "the config from Vault", func() bool { v := r.View(); return v.Config != nil && v.Where == store.Vault })
	v.mu.Lock()
	v.away = true
	v.mu.Unlock()
	if msg, err := r.Forget(); err != nil || msg != "Config forgotten. Vault deletes its sealed copy as soon as it answers" {
		t.Fatal(msg, err)
	}
	r.mu.Lock()
	r.settledAt = time.Time{}
	r.mu.Unlock()
	v.mu.Lock()
	v.away = false
	v.mu.Unlock()
	waitFor(t, "Vault's copy deleted", func() bool { v.mu.Lock(); defer v.mu.Unlock(); return v.sealed == nil && !r.Store.Pending() })
	stop()
	<-done
}

// Check Connection tries every address on every port and says which answered: 443 answering doesn't
// hide 8123 not answering, as a single "reached" did.
func TestCheck(t *testing.T) {
	r := newRig(t, true)
	settings.Save(r.Dir, settings.Settings{Ports: []uint16{8123}})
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
	r.view = View{} // so the wait below is for the run's own pass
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
	r.view = View{} // so the wait below is for the run's own pass at home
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

// Off away from home keeps the home servers blocked: their addresses on lo, nothing carried, so an app's
// login never goes to a device with that address on this Wi-Fi. Off at home lets them go.
func TestOffAwayBlocks(t *testing.T) {
	r := newRig(t, true)
	r.SetOn(false)
	if v := r.View(); v.Mode != Off || r.tun.up || len(r.loop.have) != 1 || !r.arp.on || len(r.relay.targets) == 0 {
		t.Fatalf("away: mode %v tun %v lo %v arp %v", v.Mode, r.tun.up, r.loop.have, r.arp.on)
	}
	r.here = home
	r.AddHome()
	if v := r.View(); v.Mode != Off || !v.AtHome || len(r.loop.have) != 0 || r.arp.on {
		t.Fatalf("home: %+v lo %v", v, r.loop.have)
	}
}

// Stopped away from home with Start with Wi-Fi on, the addresses stay on lo (nothing answers on them) for
// the next run to take over; with it off, nothing would start the app again, so they go.
func TestStopAwayKeepsBlocked(t *testing.T) {
	for _, auto := range []bool{true, false} {
		r := newRig(t, true)
		q2app := "name=Home Tunnel\nrow=network\nroot=1\n"
		if auto {
			q2app += "wifi=1\n"
		}
		os.WriteFile(filepath.Join(r.Dir, "q2app"), []byte(q2app), 0o644)
		r.Every = time.Hour
		r.view = View{} // so the wait below is for the run's own pass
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
		<-done
		kept := len(r.loop.have) == 1 && r.arp.on
		if kept != auto || r.relay.targets != nil || r.tun.up {
			t.Fatalf("autostart %v: lo %v arp %v relay %v tun %v", auto, r.loop.have, r.arp.on, r.relay.targets, r.tun.up)
		}
	}
}

func mustAddr(s string) netip.Addr { return netip.MustParseAddr(s) }

// withNames gives the rig a resolv.conf naming the Wi-Fi's name server, and a name server of its own taken
// as listening.
func (r *rig) withNames(t *testing.T) {
	t.Helper()
	r.ResolvPath = filepath.Join(t.TempDir(), "resolv.conf")
	os.WriteFile(r.ResolvPath, []byte("nameserver 203.0.113.53 # wlan0\n"), 0o644)
	r.DNSAddr = "127.0.0.1:0"
	r.dnsUp = true
}

func (r *rig) resolv() string { b, _ := os.ReadFile(r.ResolvPath); return string(b) }

// dnsServer is a name server on 127.0.0.1 that answers every question with no records.
func dnsServer(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			b := append([]byte(nil), buf[:n]...)
			b[2] |= 0x80 // a response
			b[3] = 0x80  // recursion available, NOERROR
			pc.WriteTo(b, from)
		}
	}()
	return pc.LocalAddr().String()
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for i := 0; !cond(); i++ {
		if i > 500 {
			t.Fatalf("never %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// Away, the home DNS server is found through the tunnel, with nothing set up: the first place that
// answers as one, best first, a public server in the config never tried. It is kept for the next start,
// and the Q2's names then go to the app.
func TestFindsHomeDNS(t *testing.T) {
	r := newRig(t, false)
	r.withNames(t)
	settings.Save(r.Dir, settings.Settings{Hosts: []netip.Addr{mustAddr("192.168.1.20"), mustAddr("192.168.1.30")}})
	r.tun.route = map[string]string{"192.168.1.30:53": dnsServer(t)}
	text := strings.Replace(cfgText, "Address = 10.8.0.2/24\n", "Address = 10.8.0.2/24\nDNS = 1.1.1.1\n", 1)
	os.WriteFile(filepath.Join(r.root, "peer1.conf"), []byte(text), 0o644)
	if _, err := r.Import("peer1.conf"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "found", func() bool { return r.View().Names.State == NamesOn })
	n := r.View().Names
	if n.DNS != netip.MustParseAddrPort("192.168.1.30:53") || n.How != HowServer || !n.Active || n.Problem != "" {
		t.Fatalf("%+v", n)
	}
	if !strings.HasPrefix(r.resolv(), "nameserver 127.0.0.1 # q2-tunnel\n") {
		t.Fatalf("resolv.conf %q", r.resolv())
	}
	r.tun.mu.Lock()
	dialed := slices.Clone(r.tun.dialed)
	r.tun.mu.Unlock()
	if !slices.Contains(dialed, "192.168.1.20:53") || slices.Contains(dialed, "1.1.1.1:53") {
		t.Fatalf("tried %v", dialed)
	}
	h := r.homeNames()
	if h.Server != n.DNS || h.Dial == nil || !h.Inside(mustAddr("192.168.1.50")) || h.Inside(mustAddr("1.1.1.1")) ||
		h.Inside(mustAddr("10.8.0.2")) || h.Inside(mustAddr("172.16.0.5")) {
		t.Fatalf("%+v", h)
	}
	next := &App{Dir: r.Dir}
	next.loadKept()
	if next.kept.Server != n.DNS || next.kept.How != HowServer {
		t.Fatalf("kept %+v", next.kept)
	}
}

// Where the home DNS server may be, best first: the config's DNS line, a home Wi-Fi's own name servers,
// the home servers; each once, private and carried by the tunnel, never the tunnel's own address.
func TestCandidates(t *testing.T) {
	c, err := conf.Parse(strings.Replace(cfgText, "Address = 10.8.0.2/24\n", "Address = 10.8.0.2/24\nDNS = 1.1.1.1, 192.168.1.2, 10.8.0.2\n", 1))
	if err != nil {
		t.Fatal(err)
	}
	s := settings.Settings{Hosts: []netip.Addr{mustAddr("192.168.1.20"), mustAddr("172.16.0.5")},
		Homes: []homenet.Network{{SSID: "Home", Gateway: home.Gateway, DNS: []netip.Addr{mustAddr("192.168.1.1"), mustAddr("192.168.1.2")}}}}
	var got []string
	for _, x := range candidates(s, c) {
		got = append(got, x.Addr.String()+" "+x.How)
	}
	want := []string{"192.168.1.2:53 config", "192.168.1.1:53 wifi", "10.8.0.1:53 server", "192.168.1.20:53 server"}
	if !slices.Equal(got, want) {
		t.Fatalf("%q", got)
	}
}

// On a saved home Wi-Fi, the private name servers it hands out are noted on it; a public one isn't.
func TestHomeWifiDNSNoted(t *testing.T) {
	r := newRig(t, true)
	r.withNames(t)
	os.WriteFile(r.ResolvPath, []byte("nameserver 192.168.1.1 # wlan0\nnameserver 203.0.113.53 # wlan0\n"), 0o644)
	r.here = home
	r.AddHome()
	if h := settings.Load(r.Dir).Homes[0]; !slices.Equal(h.DNS, []netip.Addr{mustAddr("192.168.1.1")}) {
		t.Fatalf("%+v", h)
	}
}

// What home names do, here and now.
func TestNamesStates(t *testing.T) {
	r := newRig(t, true)
	r.withNames(t)
	r.SetNamesOn(false)
	if n := r.View().Names; n.State != NamesOff || n.Active || r.resolv() != "nameserver 203.0.113.53 # wlan0\n" {
		t.Fatalf("off: %+v", n)
	}
	r.SetNamesOn(true) // 10.8.0.1, the one place to look, doesn't answer
	waitFor(t, "none found", func() bool { return r.View().Names.State == NamesNone })
	if n := r.View().Names; n.Tried != 1 || n.Active {
		t.Fatalf("none: %+v", n)
	}
	r.SetHomeDNS("192.168.1.10:5335")
	if n := r.View().Names; n.State != NamesOn || n.How != HowSet || !n.Active || r.homeNames().Server.Port() != 5335 {
		t.Fatalf("typed: %+v", n)
	}
	r.SetOn(false) // away: paused, and with no names to keep from this Wi-Fi, out of the way
	if n := r.View().Names; n.State != NamesPaused || n.Active || r.homeNames().Dial != nil {
		t.Fatalf("paused: %+v", n)
	}
	r.Learn("nas.lan", []netip.Addr{mustAddr("192.168.1.20")})
	r.Reconcile()
	if n := r.View().Names; !n.Active {
		t.Fatalf("paused with a name to keep from this Wi-Fi: %+v", n)
	}
	r.SetOn(true)
	r.here = home
	r.AddHome()
	r.SetHomeDNS("192.168.1.1")
	os.WriteFile(r.ResolvPath, []byte("nameserver 192.168.1.1 # wlan0\n"), 0o644)
	r.Reconcile()
	if n := r.View().Names; n.State != NamesWifi || n.Active {
		t.Fatalf("at home: %+v", n)
	}
	r.heard(netip.MustParseAddrPort("192.168.1.1:53"), false)
	os.WriteFile(r.ResolvPath, []byte("nameserver 203.0.113.53 # wlan0\n"), 0o644)
	r.Reconcile()
	if n := r.View().Names; n.State != NamesOn || !strings.HasPrefix(n.Problem, "No answer from your home DNS server, 192.168.1.1") {
		t.Fatalf("not answering: %+v", n)
	}
}

// Away, a look that finds nothing before the tunnel has shaken hands doesn't take the known server as
// not answering; after a handshake, it does.
func TestLookBeforeHandshake(t *testing.T) {
	r := newRig(t, true)
	r.withNames(t)
	settings.Save(r.Dir, settings.Settings{Hosts: []netip.Addr{mustAddr("192.168.1.30")}})
	server := netip.MustParseAddrPort("192.168.1.30:53")
	r.kept = kept{Server: server, How: HowServer} // from the last run; nothing answers now
	r.Reconcile()
	r.looks.Wait()
	if n := r.View().Names; n.State != NamesOn || n.Problem != "" || n.DNS != server {
		t.Fatalf("before a handshake: %+v", n)
	}
	r.tun.mu.Lock()
	r.tun.st.LastHandshake = time.Now()
	r.tun.mu.Unlock()
	r.mu.Lock()
	r.find.again = true
	r.mu.Unlock()
	r.Reconcile()
	r.looks.Wait()
	r.Reconcile()
	if n := r.View().Names; n.State != NamesOn || !strings.HasPrefix(n.Problem, "No answer from your home DNS server, 192.168.1.30") ||
		!strings.HasSuffix(n.Problem, "let it answer the tunnel's too") {
		t.Fatalf("after a handshake: %+v", n)
	}
}

// The log says what the app is doing when it changes, with what went through the tunnel while it waits
// for a handshake, and when the home DNS server stops answering.
func TestNoteState(t *testing.T) {
	r := newRig(t, true)
	var mu sync.Mutex
	var lines []string
	r.Logf = func(f string, args ...any) { mu.Lock(); lines = append(lines, fmt.Sprintf(f, args...)); mu.Unlock() }
	now := time.Now()
	r.Now = func() time.Time { return now }
	r.noted = "" // what setting the rig up logged
	r.tun.st = tunnel.Status{Tx: 148, Endpoint: "203.0.113.9:51820"}
	r.Reconcile()
	r.Reconcile() // the same: not again
	now = now.Add(noteEvery)
	r.tun.st.Tx = 444
	r.Reconcile() // still no handshake, 2 minutes on: again
	r.tun.mu.Lock()
	r.tun.st.LastHandshake, r.tun.st.Rx = now, 92
	r.tun.mu.Unlock()
	r.Reconcile()
	r.heard(netip.MustParseAddrPort("192.168.1.20:53"), false)
	r.heard(netip.MustParseAddrPort("192.168.1.20:53"), false)
	mu.Lock()
	defer mu.Unlock()
	want := []string{
		"away (Q2 192.168.1.77, router 192.168.1.1) · tunnel up, no handshake yet · home names off · sent 148 B, received 0 B, server 203.0.113.9:51820",
		"away (Q2 192.168.1.77, router 192.168.1.1) · tunnel up, no handshake yet · home names off · sent 444 B, received 0 B, server 203.0.113.9:51820",
		"away (Q2 192.168.1.77, router 192.168.1.1) · tunnel connected · home names off · sent 444 B, received 92 B, server 203.0.113.9:51820",
		"home DNS server 192.168.1.20:53 didn't answer",
	}
	if !slices.Equal(lines, want) {
		t.Fatalf("%q", lines)
	}
}

// Away, a handshake is asked for as the tunnel comes up, and again when the network changes before one
// has come back (a Wi-Fi just joined, still settling); not once the tunnel is connected.
func TestHandshakeAgainWhenNetworkSettles(t *testing.T) {
	r := newRig(t, true)
	pokes := func() int {
		r.tun.mu.Lock()
		defer r.tun.mu.Unlock()
		n := 0
		for _, d := range r.tun.dialed {
			if d == "10.8.0.1:80" {
				n++
			}
		}
		return n
	}
	waitFor(t, "a handshake asked for as the tunnel came up", func() bool { return pokes() == 1 })
	r.Reconcile()
	r.here.Own = []netip.Addr{mustAddr("192.168.1.78")} // a new lease
	r.Reconcile()
	waitFor(t, "a handshake asked for again", func() bool { return pokes() == 2 })
	r.tun.mu.Lock()
	r.tun.st.LastHandshake = time.Now()
	r.tun.mu.Unlock()
	r.here.Own = []netip.Addr{mustAddr("192.168.1.79")}
	r.Reconcile()
	time.Sleep(50 * time.Millisecond)
	if pokes() != 2 {
		t.Fatalf("connected, yet asked again: %d", pokes())
	}
}

// A name the home DNS server placed at home has its addresses carried away from home (the tunnel
// willing), at once; it's kept on the card for the next start, until placed elsewhere, forgotten, or
// unasked for 30 days.
func TestKnownNames(t *testing.T) {
	r := newRig(t, true)
	now := time.Now()
	r.Now = func() time.Time { return now }
	r.Reconcile()
	r.Learn("nas.lan", []netip.Addr{mustAddr("192.168.1.20"), mustAddr("172.16.0.9")})
	if !slices.Contains(r.loop.have, mustAddr("192.168.1.20")) {
		t.Fatalf("not on lo before the answer: %v", r.loop.have)
	}
	r.Learn("music.home.example.com", []netip.Addr{mustAddr("192.168.1.20")})
	r.Reconcile()
	v := r.View()
	if len(v.Known) != 2 || v.Known[0].Name != "music.home.example.com" || len(v.Known[1].Addrs) != 2 {
		t.Fatalf("known %+v", v.Known)
	}
	if !slices.ContainsFunc(v.Skipped, func(k Skip) bool { return k.Addr == mustAddr("172.16.0.9") }) {
		t.Fatalf("an address the tunnel doesn't carry was claimed: %+v", v.Skipped)
	}
	next := &App{Dir: r.Dir, Now: r.Now}
	next.loadKept()
	if !next.knownHome("nas.lan") || !next.knownHome("music.home.example.com") {
		t.Fatalf("not kept: %+v", next.kept)
	}
	r.Unlearn("music.home.example.com")
	if err := r.ForgetName("nowhere.lan"); err == nil {
		t.Fatal("forgot a name not known")
	}
	now = now.Add(29 * 24 * time.Hour)
	r.Reconcile()
	if len(r.View().Known) != 1 || !slices.Contains(r.loop.have, mustAddr("192.168.1.20")) {
		t.Fatalf("known %+v lo %v", r.View().Known, r.loop.have)
	}
	now = now.Add(2 * 24 * time.Hour)
	r.Reconcile()
	if len(r.View().Known) != 0 || slices.Contains(r.loop.have, mustAddr("192.168.1.20")) {
		t.Fatalf("kept past its time: %+v %v", r.View().Known, r.loop.have)
	}
}

// New names are taken at most learnBurst in learnEvery; with nameCap kept, a new one only replaces one
// unasked for a week, so a flood of new names can't push out the ones in use.
func TestLearnLimits(t *testing.T) {
	r := newRig(t, true)
	now := time.Now()
	r.Now = func() time.Time { return now }
	r.Reconcile()
	addr := []netip.Addr{mustAddr("192.168.1.20")}
	for i := 0; i < learnBurst; i++ {
		if !r.Learn(fmt.Sprintf("b%d.lan", i), addr) {
			t.Fatalf("name %d refused within the burst", i)
		}
	}
	if r.Learn("one-too-many.lan", addr) || r.knownHome("one-too-many.lan") {
		t.Fatal("past the burst, taken")
	}
	if !r.Learn("b0.lan", addr) {
		t.Fatal("a known name asked again refused")
	}
	now = now.Add(learnEvery) // the burst's window over
	for i := learnBurst; i < nameCap; i++ {
		now = now.Add(learnEvery / learnBurst)
		if !r.Learn(fmt.Sprintf("b%d.lan", i), addr) {
			t.Fatalf("name %d refused", i)
		}
	}
	now = now.Add(learnEvery)
	if r.Learn("new.lan", addr) {
		t.Fatal("past the cap, a name in use pushed out")
	}
	now = now.Add(evictAfter)
	r.Learn("b5.lan", addr) // asked again lately: stays
	if !r.Learn("new.lan", addr) || !r.knownHome("b5.lan") || len(r.kept.Names) != nameCap {
		t.Fatalf("a week on, not taken in an unasked one's place: %d kept", len(r.kept.Names))
	}
}

// A name is a home name only when its address is in the home's ranges: the config's private ones, and
// around the home servers and the home DNS server, not any private address the tunnel carries.
func TestHomeRanges(t *testing.T) {
	c, err := conf.Parse(strings.Replace(cfgText, "AllowedIPs = 10.8.0.1/32, 192.168.1.0/24", "AllowedIPs = 0.0.0.0/0, 10.8.0.0/24", 1))
	if err != nil {
		t.Fatal(err)
	}
	s := settings.Settings{Hosts: []netip.Addr{mustAddr("192.168.2.40")}}
	got := homeRanges(s, c, netip.MustParseAddrPort("192.168.1.2:53"))
	want := []netip.Prefix{netip.MustParsePrefix("10.8.0.0/24"), netip.MustParsePrefix("192.168.2.0/24"), netip.MustParsePrefix("192.168.1.0/24")}
	if !slices.Equal(got, want) {
		t.Fatalf("%v", got)
	}
	in := inside(c, got)
	for a, want := range map[string]bool{"192.168.1.150": true, "192.168.2.9": true, "10.8.0.1": true,
		"10.0.0.5": false, "192.168.7.1": false, "172.16.0.1": false, "10.8.0.2": false, "8.8.8.8": false} {
		if in(mustAddr(a)) != want {
			t.Errorf("%s: %v", a, !want)
		}
	}
}

// The name server reaches the home DNS server directly at home, through the tunnel away, and not at all
// while off.
func TestNamesDialer(t *testing.T) {
	r := newRig(t, true)
	r.Reconcile()
	if r.namesDialer(Away) == nil || r.namesDialer(Off) != nil || r.namesDialer(NotSetUp) != nil {
		t.Fatal("dialers")
	}
	r.namesDialer(Away)(context.Background(), "udp", "192.168.1.20:53")
	if !slices.Contains(r.tun.dialed, "192.168.1.20:53") {
		t.Fatal("away, the home DNS server wasn't asked through the tunnel")
	}
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	defer l.Close()
	if c, err := r.namesDialer(Home)(context.Background(), "tcp", l.Addr().String()); err != nil {
		t.Fatalf("at home the dial isn't direct: %v", err)
	} else {
		c.Close()
	}
}

// With home names on and a home DNS server, the app's name server goes first in resolv.conf; with them
// off, and at a stop, the file is as the DHCP client wrote it.
func TestResolvConf(t *testing.T) {
	r := newRig(t, true)
	r.ResolvPath = filepath.Join(t.TempDir(), "resolv.conf")
	os.WriteFile(r.ResolvPath, []byte("nameserver 203.0.113.53 # wlan0\n"), 0o644)
	r.DNSAddr = "127.0.0.1:0"
	r.Every = time.Hour
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan error)
	go func() { done <- r.Run(ctx) }()
	waitFor(t, "the name server listening", func() bool { r.mu.Lock(); defer r.mu.Unlock(); return r.dnsUp })
	r.Reconcile()
	if r.View().Mode != Away || r.resolv() != "nameserver 203.0.113.53 # wlan0\n" {
		t.Fatalf("changed without a home DNS server: %q", r.resolv())
	}
	if _, err := r.SetHomeDNS("192.168.1.10:5335"); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(r.resolv(), "nameserver 127.0.0.1 # q2-tunnel\n") || !r.View().Names.Active {
		t.Fatalf("on: %q %+v", r.resolv(), r.View().Names)
	}
	if got := r.wifiDNS(); len(got) != 1 || got[0] != netip.MustParseAddrPort("203.0.113.53:53") {
		t.Fatalf("the Wi-Fi's servers: %v", got)
	}
	r.SetNamesOn(false)
	if r.resolv() != "nameserver 203.0.113.53 # wlan0\n" || r.View().Names.Active {
		t.Fatalf("off: %q", r.resolv())
	}
	r.SetNamesOn(true)
	stop()
	<-done
	if r.resolv() != "nameserver 203.0.113.53 # wlan0\n" {
		t.Fatalf("after the stop: %q", r.resolv())
	}
}

// Keepalive off reaches the tunnel as a config without PersistentKeepalive; back to the config's, it's back.
func TestKeepaliveOff(t *testing.T) {
	r := newRig(t, true)
	r.Reconcile()
	if r.tun.cfg.Peers[0].Keepalive != 25 {
		t.Fatalf("keepalive %d", r.tun.cfg.Peers[0].Keepalive)
	}
	r.SetKeepalive("off")
	if r.tun.cfg.Peers[0].Keepalive != 0 {
		t.Fatal("still kept alive")
	}
	if c := r.View().Config; c.Peers[0].Keepalive != 25 {
		t.Fatal("the kept config itself was changed")
	}
	r.SetKeepalive("")
	if r.tun.cfg.Peers[0].Keepalive != 25 {
		t.Fatal("not back")
	}
	if err := r.SetKeepalive("sometimes"); err == nil {
		t.Fatal("nonsense taken")
	}
}

// An open Wi-Fi can't be saved as home, and a home saved without its security (an earlier version) gets
// it when the Q2 is next on it.
func TestHomeSecurity(t *testing.T) {
	r := newRig(t, true)
	r.here = homenet.Here{Network: homenet.Network{SSID: "Free", Gateway: "12:12:12:12:12:12", Security: "NONE"}}
	if _, err := r.AddHome(); err == nil || !strings.Contains(err.Error(), "open Wi-Fi") {
		t.Fatalf("an open Wi-Fi saved as home: %v", err)
	}
	settings.Save(r.Dir, settings.Settings{Homes: []homenet.Network{{SSID: "Home", Gateway: home.Gateway}}})
	r.here = homenet.Here{Network: homenet.Network{SSID: "Home", Gateway: home.Gateway, Security: "WPA2-PSK"}}
	r.Reconcile()
	if h := settings.Load(r.Dir).Homes[0]; h.Security != "WPA2-PSK" || r.View().Mode != Home {
		t.Fatalf("%+v, mode %v", h, r.View().Mode)
	}
}

// A stop puts resolv.conf back at once, even while a reconcile holds the app (one waiting on the tunnel,
// say): the launcher KILLs the app 2 s after its TERM.
func TestStopRestoresResolvConfAtOnce(t *testing.T) {
	r := newRig(t, true)
	r.ResolvPath = filepath.Join(t.TempDir(), "resolv.conf")
	os.WriteFile(r.ResolvPath, []byte("nameserver 127.0.0.1 # q2-tunnel\nnameserver 203.0.113.53 # wlan0\n"), 0o644)
	r.recon.Lock() // a reconcile still running
	defer r.recon.Unlock()
	r.release()
	if b, _ := os.ReadFile(r.ResolvPath); string(b) != "nameserver 203.0.113.53 # wlan0\n" {
		t.Fatalf("%q", b)
	}
}
