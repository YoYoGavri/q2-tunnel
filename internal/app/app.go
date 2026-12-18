// Package app keeps the Q2 in step with where it is. Every few seconds, and after every change on the
// page, it reads the network the Q2 is on:
//
//   - on a home Wi-Fi (settings.Homes), the tunnel is down and nothing is changed: apps reach the home
//     servers directly;
//   - anywhere else, the tunnel is up, each home server's address is on lo (internal/loopback) with a
//     listener on each port (internal/relay) that carries the connection through the tunnel. An app keeps
//     the address it was set up with at home and can't tell the difference.
//
// Away from home the addresses stay on lo even while the tunnel can't connect: an app's connection then
// fails, rather than going to whichever device has that address on a café's Wi-Fi, with the app's token.
// Run undoes all of it when it ends, and a run that was killed is cleaned up at the next start.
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
	"q2-tunnel/internal/homenet"
	"q2-tunnel/internal/loopback"
	"q2-tunnel/internal/relay"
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
	CleanupStale() error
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
	Recover() error
}

// Mode is what the app is doing.
type Mode int

const (
	NotSetUp Mode = iota // no config kept
	Off                  // turned off on the page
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
	Tunnel    tunnel.Status
	Here      homenet.Here
	Config    *conf.Config
	Where     store.Where
	ConfigErr string       // the kept config couldn't be read
	MTU       int          // the tunnel's packet size: the one chosen on the page, else the config's
	Claimed   []netip.Addr // home addresses on lo now
	Skipped   []Skip
	Problems  []string // what failed (an address or port the Q2 wouldn't take)
}

// App is the running app.
type App struct {
	Tun       Tunnel
	Loop      Looper
	Relay     Relayer
	ARP       Guard
	Here      func() homenet.Here
	Quick     func() homenet.Here // the network's addresses alone, read at once (homenet.Quick); nil: none
	Store     store.Store
	Dir       string // the app's card folder (.tunnel)
	StatePath string // Q2 Pod's status file (/tmp/q2-tunnel.state)
	Every     time.Duration
	Logf      func(string, ...any)
	Now       func() time.Time

	recon sync.Mutex // one reconcile at a time

	mu     sync.Mutex
	cfg    *conf.Config
	where  store.Where
	cfgErr string
	view   View

	// out guards the status file; stopping, set at a stop, keeps a reconcile still running from writing
	// it again.
	out      sync.Mutex
	stopping bool
	wrote    string

	failing map[string]bool // the problems of the last reconcile, logged when they first came

	// what the tunnel was last given (Reconcile's alone): a new config or packet size starts it again
	applied    *conf.Config
	appliedMTU int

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

// hosts are the home servers: the config's own (its /32 AllowedIPs) and the ones added on the page.
func hosts(s settings.Settings, c *conf.Config) []netip.Addr {
	var out []netip.Addr
	if c != nil {
		out = append(out, c.Hosts()...)
	}
	for _, h := range s.Hosts {
		if !slices.Contains(out, h) {
			out = append(out, h)
		}
	}
	return out
}

// claims sorts the home servers into those the tunnel takes on this network and those it can't.
func claims(s settings.Settings, c *conf.Config, here homenet.Here) ([]netip.Addr, []Skip) {
	var take []netip.Addr
	var skip []Skip
	for _, h := range hosts(s, c) {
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

// Reconcile brings lo, the listeners, the ARP guard, the tunnel and the status file in line with where
// the Q2 is now.
func (a *App) Reconcile() { a.reconcile(a.Here(), false) }

// reconcile is Reconcile on the network here. The addresses go on lo before the tunnel comes up, as
// bringing it up can wait seconds on a name lookup: meanwhile an app's connection fails rather than
// leaving on the Wi-Fi. quick is the first pass at a start (Run), on the network read in part: it
// claims the addresses and touches nothing else.
func (a *App) reconcile(here homenet.Here, quick bool) {
	a.recon.Lock()
	defer a.recon.Unlock()
	s := settings.Load(a.Dir)
	a.mu.Lock()
	c, where, cfgErr := a.cfg, a.where, a.cfgErr
	a.mu.Unlock()

	mode := Away
	switch {
	case c == nil:
		mode = NotSetUp
	case s.Off:
		mode = Off
	case s.IsHome(here.Network):
		mode = Home
	}
	failing := map[string]bool{}
	var take []netip.Addr
	var skip []Skip
	if mode == Away {
		take, skip = claims(s, c, here)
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
	if !quick {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if c != a.applied || s.MTU != a.appliedMTU {
			if err := a.Tun.Configure(ctx, c, s.MTU); err != nil {
				failing["tunnel: "+err.Error()] = true
			}
			a.applied, a.appliedMTU = c, s.MTU
		}
		wasUp := a.Tun.Status().Up
		if err := a.Tun.SetUp(ctx, mode == Away); err != nil {
			failing["tunnel: "+err.Error()] = true
		}
		if mode == Away && !wasUp && len(take) > 0 {
			go a.poke(take[0], s.AllPorts()[0]) // a handshake now, so the page and the icon show it
		}
	}

	st := a.Tun.Status()
	a.writeState(mode, st, s)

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
	a.view = View{Mode: mode, Tunnel: st, Here: here, Config: c, Where: where, ConfigErr: cfgErr, MTU: mtu,
		Claimed: take, Skipped: skip, Problems: problems}
	a.mu.Unlock()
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

// release drops the status file for good: the first thing a stop does.
func (a *App) release() {
	a.out.Lock()
	defer a.out.Unlock()
	a.stopping = true
	os.Remove(a.StatePath)
}

// Run cleans a killed run's leftovers, loads the kept config, reconciles every few seconds, and when ctx
// ends undoes it all.
func (a *App) Run(ctx context.Context) error {
	if err := a.Loop.CleanupStale(); err != nil {
		a.logf("%v", err)
	}
	if err := a.ARP.Recover(); err != nil {
		a.logf("ARP guard: %v", err)
	}
	a.out.Lock()
	a.stopping = false
	a.out.Unlock()
	go func() { <-ctx.Done(); a.release() }()
	a.load()
	go a.Tun.Maintain(ctx)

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
			a.Reconcile()
		}
	}
}

func (a *App) shutdown() {
	a.release()
	a.Relay.Close()
	a.Loop.Close()
	a.ARP.Set(false)
	a.Tun.Close()
}

// load reads the kept config; the next reconcile gives it to the tunnel.
func (a *App) load() {
	c, w, err := a.Store.Load()
	msg := ""
	if err != nil {
		msg = err.Error()
		a.logf("config: %v", err)
	}
	a.setConfig(c, w, msg)
}

func (a *App) setConfig(c *conf.Config, w store.Where, msg string) {
	a.mu.Lock()
	a.cfg, a.where, a.cfgErr = c, w, msg
	a.mu.Unlock()
}

// Import takes the card's .conf file name (in the card's top folder) as the tunnel's config.
func (a *App) Import(name string) (string, error) {
	if name == "" || filepath.Base(name) != name || strings.HasPrefix(name, ".") {
		return "", errors.New("no such file")
	}
	c, w, err := a.Store.Import(filepath.Join(filepath.Dir(a.Dir), name))
	if c == nil {
		return "", err
	}
	a.setConfig(c, w, "")
	a.Reconcile()
	msg := "Set up: " + name + " deleted from the card"
	if err != nil {
		msg = "Set up, but " + err.Error()
	}
	return msg, nil
}

// Forget deletes the kept config: the tunnel can't come up until another is imported.
func (a *App) Forget() error {
	if err := a.Store.Forget(); err != nil {
		return err
	}
	a.setConfig(nil, store.Nowhere, "")
	a.Reconcile()
	return nil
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

// AddHome saves the Wi-Fi the Q2 is on now as a home.
func (a *App) AddHome() (string, error) {
	here := a.Here()
	if here.Gateway == "" {
		return "", errors.New("Can't read this Wi-Fi's router yet. Try again in a moment")
	}
	n := homenet.Network{SSID: here.SSID, Gateway: here.Gateway}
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
		list = hosts(s, v.Config)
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

func writeWhole(path, text string) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(text), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
