// Package app keeps the Q2 in step with where it is. Every few seconds, and after every change on the
// page, it reads the network the Q2 is on:
//
//   - on a home Wi-Fi (settings.Homes), the tunnel is down and nothing is changed: apps reach the home
//     servers directly;
//   - anywhere else, the tunnel is up, each home server's address is on lo (internal/loopback) with a
//     listener on each port (internal/relay) that carries the connection through the tunnel. An app keeps
//     the address it was set up with at home and can't tell the difference.
//
// Away from home the addresses stay on lo even while the tunnel can't connect, while it's turned off, and
// after the app stops (Start with Wi-Fi on brings it back): an app's connection then fails, rather than
// going to whichever device has that address on a café's Wi-Fi, with the app's token.
//
// With Home Names on, the app is also the Q2's name server (internal/dnsfwd, names.go): each name is asked
// of the home DNS server first, which the app finds itself, and the names it places at home have their
// addresses carried like the home servers' while away.
package app

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"q2-tunnel/internal/conf"
	"q2-tunnel/internal/dnsfwd"
	"q2-tunnel/internal/homenet"
	"q2-tunnel/internal/loopback"
	"q2-tunnel/internal/relay"
	"q2-tunnel/internal/resolvconf"
	"q2-tunnel/internal/safefile"
	"q2-tunnel/internal/settings"
	"q2-tunnel/internal/store"
	"q2-tunnel/internal/tunnel"
)

// Tunnel is internal/tunnel's.
type Tunnel interface {
	Configure(context.Context, *conf.Config, int) error
	SetUp(context.Context, bool) error
	Status() tunnel.Status
	Dial(ctx context.Context, network, addr string) (net.Conn, error)
	Maintain(context.Context)
	Close()
}

// Looper is internal/loopback's Manager.
type Looper interface {
	Sync([]netip.Addr) error
	Adopt() error
	Close() error
}

// Relayer is internal/relay's.
type Relayer interface {
	Sync([]relay.Target) map[netip.AddrPort]error
	Close()
}

// Guard is internal/arpguard's.
type Guard interface {
	Set(bool) error
}

// Mode is what the app is doing.
type Mode int

const (
	NotSetUp Mode = iota // no config kept
	Off                  // turned off on the page; away from home the home servers stay blocked
	Home                 // on a home Wi-Fi: straight to the servers
	Away                 // anywhere else: through the tunnel
)

// Skip is a home address the tunnel can't take on this network, and why.
type Skip struct {
	Addr netip.Addr
	Why  string
}

// View is what the page shows, as of the last reconcile.
type View struct {
	Mode      Mode
	AtHome    bool // on a saved home Wi-Fi, whatever the mode
	Tunnel    tunnel.Status
	Here      homenet.Here
	Config    *conf.Config
	Where     store.Where
	ConfigErr string       // the kept config couldn't be read
	MTU       int          // the tunnel's packet size: the one chosen on the page, else the config's
	Claimed   []netip.Addr // home addresses on lo now
	Skipped   []Skip
	Known     []KnownName // names the home DNS server placed at home, by name: carried away from home
	Names     Names
	Problems  []string // what failed (an address or port the Q2 wouldn't take)
}

// App is the running app.
type App struct {
	Tun        Tunnel
	Loop       Looper
	Relay      Relayer
	ARP        Guard
	Here       func() homenet.Here
	Quick      func() homenet.Here // the network's addresses alone, read at once (homenet.Quick); nil: none
	Store      store.Store
	Dir        string        // the app's card folder (.tunnel, or .q2/apps/tunnel: CardRoot)
	StatePath  string        // Q2 Pod's status file (/tmp/q2-tunnel.state)
	ResolvPath string        // /etc/resolv.conf; "": home names off
	DNSAddr    string        // where the name server listens (127.0.0.1:53); "": home names off
	Direct     dnsfwd.Dialer // how the Q2 reaches its home network at home; a net.Dialer's when nil
	Every      time.Duration
	Logf       func(string, ...any)
	Now        func() time.Time

	recon sync.Mutex // one reconcile at a time

	mu        sync.Mutex
	cfg       *conf.Config
	where     store.Where
	cfgErr    string
	view      View
	kept      kept        // what home names found (names.go)
	learnedAt []time.Time // when new names were last taken (Learn)
	find      finder      // the look for the home DNS server
	health    health      // whether it answered lately
	names     dnsfwd.Home // what the name server goes by now
	dnsUp     bool        // the name server is listening
	dnsErr    string      // why it isn't
	lastHere  homenet.Here

	waiting   bool      // the config is sealed in Vault, which isn't answering yet (load)
	settling  bool      // a Vault delete is under way (settle)
	settledAt time.Time // when the last began

	saveMu sync.Mutex     // one write of namesFile at a time
	looks  sync.WaitGroup // looks for the home DNS server under way

	// out guards the status file; stopping, set at a stop, keeps a reconcile still running from writing
	// it again.
	out      sync.Mutex
	stopping bool
	wrote    string

	failing map[string]bool // the problems of the last reconcile, logged when they first came

	noted   string    // the state last logged (noteState)
	notedAt time.Time // when
	network string    // the network's gateway and the Q2's addresses on it, at the last reconcile

	// what the tunnel was last given (Reconcile's alone): a new config, packet size or keepalive starts it
	// again
	applied     *conf.Config
	appliedMTU  int
	appliedKeep string

	holdMu    sync.Mutex
	holdMode  string    // a timed Keep Wi-Fi On: "30m" or "1h"
	holdUntil time.Time // when it ends
}

func (a *App) logf(format string, args ...any) {
	if a.Logf != nil {
		a.Logf(format, args...)
	}
}

func (a *App) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}

// View is the page's view of the app.
func (a *App) View() View {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.view
}

// hosts are the home servers: the config's own (its /32 AllowedIPs), the ones added on the page, and the
// addresses of the names the home DNS server placed at home.
func hosts(s settings.Settings, c *conf.Config, learned []netip.Addr) []netip.Addr {
	var out []netip.Addr
	if c != nil {
		out = append(out, c.Hosts()...)
	}
	for _, h := range append(slices.Clone(s.Hosts), learned...) {
		if !slices.Contains(out, h) {
			out = append(out, h)
		}
	}
	return out
}

// claims sorts the home servers into those the tunnel takes on this network and those it can't.
func claims(hs []netip.Addr, c *conf.Config, here homenet.Here) ([]netip.Addr, []Skip) {
	var take []netip.Addr
	var skip []Skip
	for _, h := range hs {
		switch {
		case !loopback.Claimable(h):
			skip = append(skip, Skip{h, "Not an address the tunnel can take"})
		case !c.Allows(h):
			skip = append(skip, Skip{h, "Not in the tunnel config's AllowedIPs"})
		case h == here.GatewayIP:
			skip = append(skip, Skip{h, "This Wi-Fi's router has the same address"})
		case slices.Contains(here.Own, h) || slices.Contains(c.LocalAddrs(), h):
			skip = append(skip, Skip{h, "That's this Q2's own address"})
		default:
			take = append(take, h)
		}
	}
	return take, skip
}

// noKeepalive is c with its peers' PersistentKeepalive taken out.
func noKeepalive(c *conf.Config) *conf.Config {
	cc := *c
	cc.Peers = slices.Clone(c.Peers)
	for i := range cc.Peers {
		cc.Peers[i].Keepalive = 0
	}
	return &cc
}

// Reconcile brings lo, the listeners, the ARP guard, the tunnel, resolv.conf and the status file in line
// with where the Q2 is now.
func (a *App) Reconcile() { a.reconcile(a.Here(), false) }

// reconcile is Reconcile on the network here. The addresses go on lo before the tunnel comes up, as
// bringing it up can wait seconds on a name lookup: meanwhile an app's connection fails rather than
// leaving on the Wi-Fi. quick is a pass that claims the addresses and touches nothing else: the first at
// a start (Run), on the network read in part, and one for addresses a home name just answered (Learn).
func (a *App) reconcile(here homenet.Here, quick bool) {
	a.recon.Lock()
	defer a.recon.Unlock()
	a.out.Lock()
	stopping := a.stopping
	a.out.Unlock()
	if stopping { // a late pass (a look, a name learned) brings nothing back after a stop
		return
	}
	s := settings.Load(a.Dir)
	a.mu.Lock()
	c, where, cfgErr := a.cfg, a.where, a.cfgErr
	a.mu.Unlock()

	atHome := s.IsHome(here.Network)
	var wifi []netip.AddrPort // the Wi-Fi's name servers
	if !quick {
		wifi = a.wifiDNS()
		if atHome {
			a.noteHome(&s, here.Network, wifi)
		}
	}
	mode := Away
	switch {
	case c == nil:
		mode = NotSetUp
	case s.Off:
		mode = Off
	case atHome:
		mode = Home
	}
	failing := map[string]bool{}
	known, learned := a.knownNow()
	var take []netip.Addr
	var skip []Skip
	if mode == Away || mode == Off && !atHome { // off away from home: blocked, not let out on the Wi-Fi
		take, skip = claims(hosts(s, c, learned), c, here)
	}
	if len(take) > 0 { // before the addresses go on lo, so the Q2 never answers ARP for them
		if err := a.ARP.Set(true); err != nil {
			failing["ARP guard: "+err.Error()] = true
		}
	}
	if err := a.Loop.Sync(take); err != nil {
		failing[err.Error()] = true
	}
	var targets []relay.Target
	for _, h := range take {
		for _, p := range s.AllPorts() {
			ap := netip.AddrPortFrom(h, p)
			targets = append(targets, relay.Target{Listen: ap, Dial: ap})
		}
	}
	for addr, err := range a.Relay.Sync(targets) {
		failing[fmt.Sprintf("listen %v: %v", addr, err)] = true
	}
	if len(take) == 0 {
		if err := a.ARP.Set(false); err != nil {
			failing["ARP guard: "+err.Error()] = true
		}
	}

	a.mu.Lock()
	a.lastHere = here
	a.mu.Unlock()
	var names Names
	if !quick {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if c != a.applied || s.MTU != a.appliedMTU || s.Keepalive != a.appliedKeep {
			give := c
			if c != nil && s.Keepalive == "off" {
				give = noKeepalive(c)
			}
			if err := a.Tun.Configure(ctx, give, s.MTU); err != nil {
				failing["tunnel: "+err.Error()] = true
			}
			a.applied, a.appliedMTU, a.appliedKeep = c, s.MTU, s.Keepalive
		}
		was := a.Tun.Status()
		if err := a.Tun.SetUp(ctx, mode == Away); err != nil {
			failing["tunnel: "+err.Error()] = true
		}
		// A handshake now, so the page and the icon show it: as the tunnel comes up, and again when the
		// network changes before one has come back (a new Wi-Fi still settling drops the first).
		network := fmt.Sprint(here.GatewayIP, here.Own)
		moved := network != a.network && was.Up && !was.Fresh(a.now())
		a.network = network
		if mode == Away && (!was.Up || moved) && len(take) > 0 {
			go a.poke(take[0], s.AllPorts()[0])
		}

		// after the tunnel, which a look for the home DNS server goes through
		names = a.namesNow(s, c, mode, atHome, wifi)
		a.out.Lock()
		stopping := a.stopping
		a.out.Unlock()
		if names.Active && !stopping {
			if _, err := resolvconf.ApplyChanged(a.ResolvPath, ""); err != nil {
				failing["resolv.conf: "+err.Error()] = true
				names.Active = false
			}
		} else {
			names.Active = false
		}
		if !names.Active && a.ResolvPath != "" {
			if err := resolvconf.Restore(a.ResolvPath); err != nil {
				failing["resolv.conf: "+err.Error()] = true
			}
		}
	} else {
		names = a.View().Names // a quick pass leaves resolv.conf as it was
	}

	st := a.Tun.Status()
	a.writeState(mode, st, s)
	if !quick {
		a.noteState(mode, here, st, names)
	}

	problems := slices.Sorted(maps.Keys(failing))
	for _, p := range problems {
		if !a.failing[p] {
			a.logf("%s", p)
		}
	}
	a.failing = failing
	a.mu.Lock()
	mtu := 0
	if c != nil {
		mtu = s.MTU
		if mtu == 0 {
			mtu = c.PacketSize()
		}
	}
	a.view = View{Mode: mode, AtHome: atHome, Tunnel: st, Here: here, Config: c, Where: where, ConfigErr: cfgErr,
		MTU: mtu, Claimed: take, Skipped: skip, Known: known, Names: names, Problems: problems}
	a.mu.Unlock()
}

// noteState logs what the app is doing when it changes, and every noteEvery while the tunnel is up
// without a handshake, with what went through it: a log to read when something doesn't work away from
// home (the card keeps the last one, cmd/q2-tunnel). Never a key.
func (a *App) noteState(mode Mode, here homenet.Here, st tunnel.Status, n Names) {
	where := map[Mode]string{NotSetUp: "not set up", Off: "off", Home: "at home", Away: "away"}[mode]
	if len(here.Own) > 0 || here.GatewayIP.IsValid() {
		own := make([]string, len(here.Own))
		for i, x := range here.Own {
			own[i] = x.String()
		}
		where += " (Q2 " + strings.Join(own, ", ") + ", router " + here.GatewayIP.String() + ")"
	}
	tun := "down"
	now := a.now()
	switch {
	case st.Up && st.Fresh(now):
		tun = "connected"
	case st.Up && st.LastHandshake.IsZero():
		tun = "up, no handshake yet"
	case st.Up:
		tun = "up, no handshake since " + st.LastHandshake.Format("15:04:05")
	}
	names := map[NamesState]string{NamesOff: "off", NamesNotSetUp: "not set up", NamesFailed: "failed",
		NamesLooking: "looking for the home DNS server", NamesNone: "no home DNS server found", NamesPaused: "paused",
		NamesWifi: "through the Wi-Fi's DNS", NamesOn: "on"}[n.State]
	if n.DNS.IsValid() && (n.State == NamesOn || n.State == NamesPaused) {
		names += " via " + n.DNS.String() + " (" + n.How + ")"
	}
	if n.Problem != "" {
		names += ": " + n.Problem
	}
	state := where + " · tunnel " + tun + " · home names " + names
	a.mu.Lock()
	changed := state != a.noted
	stuck := st.Up && !st.Fresh(now) && now.Sub(a.notedAt) >= noteEvery
	if changed || stuck {
		a.noted, a.notedAt = state, now
	}
	a.mu.Unlock()
	if !changed && !stuck {
		return
	}
	if st.Up {
		state += fmt.Sprintf(" · sent %d B, received %d B", st.Tx, st.Rx)
		if st.Endpoint != "" {
			state += ", server " + st.Endpoint
		}
		if st.ResolveErr != "" {
			state += ", " + st.ResolveErr
		}
	}
	a.logf("%s", state)
}

// noteEvery is how often noteState logs a tunnel that is up without a handshake.
const noteEvery = 2 * time.Minute

// noteHome fills in what the saved home the Q2 is on lacks: its security, when it was saved before that
// was read (an earlier version), so a copy of the Wi-Fi without its password no longer passes for it; and
// the private name servers it hands out (wifi), a place to look for the home DNS server away from home.
func (a *App) noteHome(s *settings.Settings, now homenet.Network, wifi []netip.AddrPort) {
	var dns []netip.Addr
	for _, w := range wifi {
		if w.Addr().Is4() && w.Addr().IsPrivate() && len(dns) < 4 {
			dns = append(dns, w.Addr())
		}
	}
	changed := false
	for i, h := range s.Homes {
		if !h.Same(now) {
			continue
		}
		if h.Security == "" && now.Security != "" {
			s.Homes[i].Security = now.Security
			changed = true
		}
		if len(dns) > 0 && !slices.Equal(h.DNS, dns) {
			s.Homes[i].DNS = dns
			changed = true
		}
	}
	if changed {
		if err := settings.Save(a.Dir, *s); err != nil {
			a.logf("settings: %v", err)
		}
	}
}

// homeNames is what the name server goes by now.
func (a *App) homeNames() dnsfwd.Home {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.names
}

// wifiDNS are the Wi-Fi's own name servers, from resolv.conf without ours.
func (a *App) wifiDNS() []netip.AddrPort {
	b, _ := os.ReadFile(a.ResolvPath)
	return resolvconf.Upstreams(b)
}

// poke opens and closes a connection through the tunnel, which makes it shake hands with the home server.
func (a *App) poke(h netip.Addr, port uint16) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if c, err := a.Tun.Dial(ctx, "tcp", netip.AddrPortFrom(h, port).String()); err == nil {
		c.Close()
	}
}

// writeState writes Q2 Pod's status file when it changes: the status bar icon away from home (on while
// the tunnel has shaken hands lately, greyed while not), and Keep Wi-Fi On.
func (a *App) writeState(mode Mode, st tunnel.Status, s settings.Settings) {
	state := ""
	if mode == Away {
		state = "bar=off\n"
		if st.Fresh(a.now()) {
			state = "bar=on\n"
		}
	}
	if mode == Home || mode == Away {
		if m, _ := a.WifiHoldStatus(); m != "off" {
			state += "hold=1\nwifi_hold=1\n"
		}
	}
	a.out.Lock()
	defer a.out.Unlock()
	if a.stopping || state == a.wrote {
		return
	}
	if err := writeWhole(a.StatePath, state); err != nil {
		a.logf("status file: %v", err)
		return
	}
	a.wrote = state
}

// release drops the status file and puts resolv.conf back, for good: the first thing a stop does, at the
// TERM itself, before anything that could wait (Q2 Pod's launcher KILLs the app 2 s on, and a resolv.conf
// still naming our name server then would leave every name on the Q2 failing).
func (a *App) release() {
	a.out.Lock()
	defer a.out.Unlock()
	a.stopping = true
	os.Remove(a.StatePath)
	if a.ResolvPath != "" {
		if err := resolvconf.Restore(a.ResolvPath); err != nil {
			a.logf("resolv.conf: %v", err)
		}
	}
}

// Run takes over what a stopped run left, starts the name server, loads the kept config, reconciles every
// few seconds, and when ctx ends undoes it all, but what keeps the home servers blocked away from home.
func (a *App) Run(ctx context.Context) error {
	if err := a.Loop.Adopt(); err != nil {
		a.logf("%v", err)
	}
	a.out.Lock()
	a.stopping = false
	a.out.Unlock()
	go func() { <-ctx.Done(); a.release() }()
	a.load()
	go a.Tun.Maintain(ctx)
	a.loadKept()
	if a.DNSAddr != "" && a.ResolvPath != "" {
		srv := &dnsfwd.Server{Home: a.homeNames, Upstream: a.wifiDNS, Known: a.knownAt, Learn: a.Learn,
			Unlearn: a.Unlearn, Health: a.heard}
		err := srv.Start(ctx, a.DNSAddr)
		a.mu.Lock()
		a.dnsUp = err == nil
		if err != nil {
			a.dnsErr = "Port 53 is taken, by another app's name server: home names are off"
			a.logf("name server: %v", err)
		}
		a.mu.Unlock()
	}

	every := a.Every
	if every == 0 {
		every = 5 * time.Second
	}
	tick := time.NewTicker(every)
	defer tick.Stop()
	// Q2 Pod starts the app as Wi-Fi connects, other apps with it. Telling home from away takes up to
	// 1.5 s (the router's MAC) and the tunnel up to 5 s more (the server's name): the addresses go on lo
	// first, as away, so an app connecting meanwhile fails instead of sending its login to whatever has
	// the home server's address on this Wi-Fi. At home the next pass takes them off again.
	if a.Quick != nil {
		a.reconcile(a.Quick(), true)
	}
	a.Reconcile()
	for {
		select {
		case <-ctx.Done():
			a.shutdown()
			return nil
		case <-tick.C:
			if a.waitingForVault() {
				a.load()
			}
			a.settle()
			a.Reconcile()
		}
	}
}

// shutdown undoes the app's changes when it stops. Away from home, with Start with Wi-Fi on, the home
// servers' addresses stay on lo (and the ARP guard with them): nothing answers on them, so an app's
// connection fails until the next run, which takes them over (Loop.Adopt). Without Start with Wi-Fi
// nothing would bring them back, so they go. resolv.conf is always put back: with no name server
// listening, every name would fail.
func (a *App) shutdown() {
	a.release()
	a.recon.Lock()
	defer a.recon.Unlock()
	v := a.View()
	keep := len(v.Claimed) > 0 && !v.AtHome && settings.AutoStart(a.Dir)
	a.Relay.Close()
	if !keep {
		a.Loop.Close()
		a.ARP.Set(false)
	} else {
		a.logf("stopped away from home: %d home addresses stay blocked until the next start", len(v.Claimed))
	}
	if a.ResolvPath != "" {
		if err := resolvconf.Restore(a.ResolvPath); err != nil {
			a.logf("resolv.conf: %v", err)
		}
	}
	a.Tun.Close()
}

// load reads the kept config; the next reconcile gives it to the tunnel. A config sealed in Vault while
// Vault isn't answering yet (store.ErrWaiting) is read again each pass until it is (Run).
func (a *App) load() {
	c, w, err := a.Store.Load()
	msg := ""
	if err != nil {
		msg = err.Error()
		if !errors.Is(err, store.ErrWaiting) {
			a.logf("config: %v", err)
		}
	}
	a.mu.Lock()
	a.waiting = errors.Is(err, store.ErrWaiting)
	a.mu.Unlock()
	a.setConfig(c, w, msg)
}

// waitingForVault is whether the config is sealed in Vault, not read yet as Vault isn't answering.
func (a *App) waitingForVault() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.waiting
}

func (a *App) setConfig(c *conf.Config, w store.Where, msg string) {
	a.mu.Lock()
	a.cfg, a.where, a.cfgErr = c, w, msg
	a.mu.Unlock()
}

// settle has Vault delete a config that was forgotten or replaced while Vault wasn't answering, away from
// the page and the start (it can wait on Vault), one at a time, again at most every settleEvery.
func (a *App) settle() {
	a.mu.Lock()
	due := !a.settling && a.now().Sub(a.settledAt) >= settleEvery && a.Store.Pending()
	if due {
		a.settling, a.settledAt = true, a.now()
	}
	a.mu.Unlock()
	if !due {
		return
	}
	go func() {
		if err := a.Store.Settle(); err == nil {
			a.logf("Vault's copy of the forgotten config deleted")
		}
		a.mu.Lock()
		a.settling = false
		a.mu.Unlock()
	}()
}

// settleEvery is how often settle asks Vault again.
const settleEvery = time.Minute

// CardRoot is the card's top folder for the app's folder dir. That is the folder above it, .tunnel's, or
// the one above .q2/apps once Q2 Pod (2.0.6 on) has moved the app there, as q2app's relocatable=1 lets it.
func CardRoot(dir string) string {
	up := filepath.Dir(dir)
	if filepath.Base(up) == "apps" && filepath.Base(filepath.Dir(up)) == ".q2" {
		return filepath.Dir(filepath.Dir(up))
	}
	return up
}

// Import takes the card's .conf file name (in the card's top folder) as the tunnel's config: kept in
// internal storage, else sealed in Vault. Neither taking it, the error is a *store.PlainText, and
// ImportOnCard keeps it on the card in plain text if the user agrees.
func (a *App) Import(name string) (string, error) {
	return a.importWith(name, a.Store.Import)
}

// ImportOnCard is Import keeping the config in plain text on the card: the user agreed to it.
func (a *App) ImportOnCard(name string) (string, error) {
	return a.importWith(name, a.Store.ImportOnCard)
}

func (a *App) importWith(name string, keep func(string) (*conf.Config, store.Where, error)) (string, error) {
	if name == "" || filepath.Base(name) != name || strings.HasPrefix(name, ".") {
		return "", errors.New("no such file")
	}
	c, w, err := keep(filepath.Join(CardRoot(a.Dir), name))
	if c == nil {
		return "", err
	}
	a.mu.Lock()
	a.waiting = false
	a.settledAt = time.Time{}
	a.mu.Unlock()
	a.setConfig(c, w, "")
	a.Reconcile()
	a.settle()
	msg := "Set up: " + name + " deleted from the card"
	switch {
	case err != nil:
		msg = "Set up, but " + err.Error()
	case w == store.Vault:
		msg = "Set up, sealed in Vault: " + name + " deleted from the card"
	}
	return msg, nil
}

// Forget deletes the kept config: the tunnel can't come up until another is imported. The message says
// when Vault still has to delete its sealed copy.
func (a *App) Forget() (string, error) {
	if err := a.Store.Forget(); err != nil {
		return "", err
	}
	a.mu.Lock()
	a.waiting = false
	a.settledAt = time.Time{}
	a.mu.Unlock()
	a.setConfig(nil, store.Nowhere, "")
	a.forgetKept()
	a.Reconcile()
	if a.Store.Pending() {
		a.settle()
		return "Config forgotten. Vault deletes its sealed copy as soon as it answers", nil
	}
	return "Config forgotten", nil
}

// update loads the settings, changes them with f, saves them and reconciles.
func (a *App) update(f func(*settings.Settings) error) error {
	s := settings.Load(a.Dir)
	if err := f(&s); err != nil {
		return err
	}
	if err := settings.Save(a.Dir, s); err != nil {
		return err
	}
	a.Reconcile()
	return nil
}

// SetOn turns the app on or off, the choice kept.
func (a *App) SetOn(on bool) error {
	return a.update(func(s *settings.Settings) error { s.Off = !on; return nil })
}

// AddHost adds a home server's address; the message says what came of it.
func (a *App) AddHost(text string) (string, error) {
	h, err := netip.ParseAddr(strings.TrimSpace(text))
	if err != nil || !loopback.Claimable(h) {
		return "", errors.New("Type an address such as 192.168.1.50")
	}
	msg := "Added " + h.String()
	err = a.update(func(s *settings.Settings) error {
		if slices.Contains(s.Hosts, h) {
			msg = h.String() + " is already there"
			return nil
		}
		if len(s.Hosts) >= settings.MaxHosts {
			return fmt.Errorf("At most %d addresses", settings.MaxHosts)
		}
		s.Hosts = append(s.Hosts, h)
		return nil
	})
	if err != nil {
		return "", err
	}
	if v := a.View(); v.Config != nil && !v.Config.Allows(h) {
		msg += ", but the tunnel config doesn't carry it"
	}
	return msg, nil
}

// RemoveHost takes a home server's address off the page's list.
func (a *App) RemoveHost(h netip.Addr) error {
	return a.update(func(s *settings.Settings) error {
		s.Hosts = slices.DeleteFunc(s.Hosts, func(x netip.Addr) bool { return x == h })
		return nil
	})
}

// errOpenHome: an open Wi-Fi takes no password to copy, so it can't stand for home.
var errOpenHome = errors.New("An open Wi-Fi can't be a home: anyone could copy it. Give it a password first")

// AddHome saves the Wi-Fi the Q2 is on now as a home, with its security.
func (a *App) AddHome() (string, error) {
	here := a.Here()
	if here.Gateway == "" {
		return "", errors.New("Can't read this Wi-Fi's router yet. Try again in a moment")
	}
	if here.Open() {
		return "", errOpenHome
	}
	n := homenet.Network{SSID: here.SSID, Gateway: here.Gateway, Security: here.Security}
	msg := "Saved as a home Wi-Fi"
	err := a.update(func(s *settings.Settings) error {
		if s.IsHome(n) {
			msg = "Already a home Wi-Fi"
			return nil
		}
		if len(s.Homes) >= settings.MaxHomes {
			return fmt.Errorf("At most %d home Wi-Fis: forget one first", settings.MaxHomes)
		}
		s.Homes = append(s.Homes, n)
		return nil
	})
	return msg, err
}

// RemoveHome forgets the saved home Wi-Fi at index i.
func (a *App) RemoveHome(i int) error {
	return a.update(func(s *settings.Settings) error {
		if i < 0 || i >= len(s.Homes) {
			return errors.New("No such Wi-Fi")
		}
		s.Homes = slices.Delete(s.Homes, i, i+1)
		return nil
	})
}

// SetPorts sets the extra ports, beyond the defaults.
func (a *App) SetPorts(text string) error {
	ports, err := settings.ParsePorts(text)
	if err != nil {
		return err
	}
	return a.update(func(s *settings.Settings) error { s.Ports = ports; return nil })
}

// SetMTU sets the tunnel's packet size: one of settings.PacketSizes, or 0 for Automatic (the config's,
// 1280 at most). A tunnel that is up starts again with it, which drops the connections through it.
func (a *App) SetMTU(mtu int) error {
	if mtu != 0 && !slices.Contains(settings.PacketSizes, mtu) {
		return fmt.Errorf("No packet size %d", mtu)
	}
	return a.update(func(s *settings.Settings) error { s.MTU = mtu; return nil })
}

// SetHomeDNS sets the home DNS server by hand, whichever kind, on its port; empty goes back to finding it
// (Automatic). The message says what came of it.
func (a *App) SetHomeDNS(text string) (string, error) {
	dns, err := settings.ParseDNS(text)
	if err != nil {
		return "", err
	}
	if err := a.update(func(s *settings.Settings) error { s.HomeDNS = dns; return nil }); err != nil {
		return "", err
	}
	v := a.View()
	switch {
	case !dns.IsValid() && v.Names.DNS.IsValid():
		return "Automatic: found " + v.Names.DNS.Addr().String(), nil
	case !dns.IsValid():
		return "Automatic: looking for your home DNS server", nil
	case v.Config != nil && !v.Config.Allows(dns.Addr()):
		return "Saved, but the tunnel config doesn't carry " + dns.Addr().String() + ": it works at home only", nil
	}
	return "Home DNS server saved", nil
}

// SetNamesOn turns Home Names on or off, the choice kept.
func (a *App) SetNamesOn(on bool) error {
	return a.update(func(s *settings.Settings) error { s.NamesOff = !on; return nil })
}

// SetKeepalive sets keepalives: "off" whatever the config says, "" the config's. A tunnel that is up
// starts again.
func (a *App) SetKeepalive(mode string) error {
	if mode != "" && mode != "off" {
		return fmt.Errorf("unknown keepalive %q", mode)
	}
	return a.update(func(s *settings.Settings) error { s.Keepalive = mode; return nil })
}

// Probe is one address and port Check Connection tried, and whether it answered.
type Probe struct {
	AddrPort netip.AddrPort
	OK       bool
}

// checkFor is how long Check Connection waits for each address and port: all are tried at once, and
// the page has 15 s to answer.
const checkFor = 5 * time.Second

// Check tries every home server on every port, through the tunnel away from home and directly at home,
// and gives each result, by address then port, with a line saying how they were tried or, when nothing
// answered or nothing could be tried, why.
func (a *App) Check(ctx context.Context) ([]Probe, string) {
	v := a.View()
	s := settings.Load(a.Dir)
	var list []netip.Addr
	dial := a.Tun.Dial
	switch v.Mode {
	case NotSetUp:
		return nil, "Set up the tunnel first"
	case Off:
		return nil, "Home Tunnel is off"
	case Home:
		list = hosts(s, v.Config, knownAddrs(v.Known))
		var d net.Dialer
		dial = d.DialContext
	case Away:
		list = v.Claimed
	}
	if len(list) == 0 {
		return nil, "Add your home server's address first"
	}
	ctx, cancel := context.WithTimeout(ctx, checkFor)
	defer cancel()
	var out []Probe
	for _, h := range list {
		for _, p := range s.AllPorts() {
			out = append(out, Probe{AddrPort: netip.AddrPortFrom(h, p)})
		}
	}
	var wg sync.WaitGroup
	for i := range out {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if c, err := dial(ctx, "tcp", out[i].AddrPort.String()); err == nil {
				c.Close()
				out[i].OK = true
			}
		}()
	}
	wg.Wait()
	answered := slices.ContainsFunc(out, func(p Probe) bool { return p.OK })
	st := a.Tun.Status()
	switch {
	case v.Mode == Home && answered:
		return out, "At home: tried directly"
	case v.Mode == Home:
		return out, "Nothing answered at home: check the addresses and ports"
	case answered:
		return out, "Through the tunnel"
	case st.ResolveErr != "":
		return out, "Can't find your home server: " + st.ResolveErr
	case !st.Fresh(a.now()):
		return out, "No answer from your home server: check its address and that its port is open"
	}
	return out, "The tunnel works, but nothing answered"
}

// WifiHoldStatus is Keep Wi-Fi On now ("off", "30m", "1h", "always") and what is left of a timed one.
// From q2-tailscale (MIT).
func (a *App) WifiHoldStatus() (string, time.Duration) {
	if settings.Load(a.Dir).WifiHold == "always" {
		return "always", 0
	}
	a.holdMu.Lock()
	defer a.holdMu.Unlock()
	if !a.holdUntil.IsZero() {
		if left := a.holdUntil.Sub(a.now()); left > 0 {
			return a.holdMode, left
		}
		a.holdMode, a.holdUntil = "", time.Time{}
	}
	return "off", 0
}

// SetWifiHold sets Keep Wi-Fi On ("off", "30m", "1h", "always"); always is kept across restarts.
func (a *App) SetWifiHold(mode string) error {
	var dur time.Duration
	switch mode {
	case "", "off", "always":
	case "30m":
		dur = 30 * time.Minute
	case "1h":
		dur = time.Hour
	default:
		return fmt.Errorf("unknown Keep Wi-Fi On %q", mode)
	}
	a.holdMu.Lock()
	if dur > 0 {
		a.holdMode, a.holdUntil = mode, a.now().Add(dur)
	} else {
		a.holdMode, a.holdUntil = "", time.Time{}
	}
	a.holdMu.Unlock()
	return a.update(func(s *settings.Settings) error {
		s.WifiHold = ""
		if mode == "always" {
			s.WifiHold = "always"
		}
		return nil
	})
}

// writeWhole writes text to path whole, never through a link: the status file is in /tmp, where any app
// can leave one, and the card can hold them (NTFS). internal/safefile.
func writeWhole(path, text string) error { return safefile.WriteFile(path, []byte(text), 0o644) }

// knownAddrs are the known names' addresses, once each.
func knownAddrs(known []KnownName) []netip.Addr {
	var out []netip.Addr
	for _, k := range known {
		for _, x := range k.Addrs {
			if !slices.Contains(out, x) {
				out = append(out, x)
			}
		}
	}
	return out
}
