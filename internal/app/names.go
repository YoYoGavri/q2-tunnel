package app

// Home names: the app is the Q2's name server (internal/dnsfwd), and asks each name of the home DNS server
// first. Nothing about the home network is set up for it:
//
//   - the home DNS server is found (look): the first that answers as one among the tunnel config's DNS
//     line, the private name servers a saved home Wi-Fi hands out, and the home servers. It is looked for
//     again when those change, or when the Q2 goes from home to away, or when it stops answering; typed on
//     the page, it is taken as it is;
//   - a home name is one the home DNS server answers with an address on the home network (a private
//     address the tunnel carries), whatever its name (Learn).
//
// What it found is kept on the card (namesFile), so the next start knows at once: the server, and the
// names it placed at home with their addresses, which are carried away from home like the home servers'
// and never asked of another Wi-Fi's name servers.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
	"q2-tunnel/internal/loopback"
	"q2-tunnel/internal/safefile"
	"q2-tunnel/internal/settings"
)

// How the home DNS server in use came to be: typed on the page, or found where.
const (
	HowSet    = "set"    // typed on the page
	HowConfig = "config" // the tunnel config's DNS line
	HowWifi   = "wifi"   // a name server a home Wi-Fi hands out
	HowServer = "server" // a home server that answers as one
)

// NamesState is what home names are doing.
type NamesState int

const (
	NamesOff      NamesState = iota // turned off on the page
	NamesNotSetUp                   // no tunnel config
	NamesFailed                     // the name server couldn't start (Problem says why)
	NamesLooking                    // looking for the home DNS server, none known yet
	NamesNone                       // none found
	NamesPaused                     // Home Tunnel is off
	NamesWifi                       // at home, where the Wi-Fi's own name server is the home one: nothing to do
	NamesOn                         // each name is asked of the home DNS server first
)

// Names is home names as the page shows them.
type Names struct {
	On      bool // the Home Names switch
	State   NamesState
	DNS     netip.AddrPort // the home DNS server in use; invalid: none
	How     string         // how it came to be (How...)
	Tried   int            // how many places the last look tried
	Active  bool           // the Q2 asks its names of the app
	Problem string         // what's wrong, when something is
}

// KnownName is a name the home DNS server placed at home, and its addresses there.
type KnownName struct {
	Name  string
	Addrs []netip.Addr
}

// What is kept of home names, and for how long: a name for nameKeep after it was last asked, nameCap of
// them (the one asked longest ago goes), nameAddrs addresses each. A name asked again is written to the
// card again at most every seenEvery.
const (
	namesFile = "userdata/homenames.json"
	nameKeep  = 30 * 24 * time.Hour
	nameCap   = 32
	nameAddrs = 4
	seenEvery = 24 * time.Hour
)

// Looking for the home DNS server: each look waits lookFor for answers; while none is found, the next
// look is lookFirst on, the wait doubling with each look that finds none, up to lookMax. A server that
// stops answering is looked for again at most every lookAgain. At most maxCandidates places are tried.
const (
	lookFor       = 3 * time.Second
	lookFirst     = 10 * time.Second
	lookMax       = 15 * time.Minute
	lookAgain     = 30 * time.Second
	maxCandidates = 8
)

type knownName struct {
	Addrs []netip.Addr `json:"addrs"`
	Seen  time.Time    `json:"seen"` // when last asked, to within seenEvery
}

// kept is namesFile: the home DNS server last found, and the names it placed at home.
type kept struct {
	Server netip.AddrPort       `json:"server"`
	How    string               `json:"how,omitempty"`
	Names  map[string]knownName `json:"names,omitempty"`
}

// finder is the look for the home DNS server.
type finder struct {
	key     string    // the places it was looked for and the way to them, as last looked
	running bool      // a look is under way
	again   bool      // look again now: the places changed, or the server stopped answering
	againAt time.Time // when a server that stopped answering last had it looked for again
	fails   int       // looks in a row that found none
	next    time.Time // while none is known, when to look next
	tried   int       // how many places the last look tried
}

// health is whether the home DNS server answered last time it was asked.
type health struct {
	server netip.AddrPort
	ok     bool
}

// candidate is a place the home DNS server may be.
type candidate struct {
	Addr netip.AddrPort
	How  string
}

// candidates are where the home DNS server may be, best first: the tunnel config's DNS line, the private
// name servers the saved home Wi-Fis hand out, then the home servers. Each is a private IPv4 address the
// tunnel carries, port 53, so it can be asked away from home too.
func candidates(s settings.Settings, c *conf.Config) []candidate {
	var out []candidate
	own := c.LocalAddrs()
	add := func(a netip.Addr, how string) {
		ap := netip.AddrPortFrom(a, 53)
		if len(out) >= maxCandidates || !a.Is4() || !a.IsPrivate() || !c.Allows(a) || slices.Contains(own, a) ||
			slices.ContainsFunc(out, func(x candidate) bool { return x.Addr == ap }) {
			return
		}
		out = append(out, candidate{ap, how})
	}
	for _, d := range c.DNS {
		add(d, HowConfig)
	}
	for _, h := range s.Homes {
		for _, d := range h.DNS {
			add(d, HowWifi)
		}
	}
	for _, h := range hosts(s, c, nil) {
		add(h, HowServer)
	}
	return out
}

// inside is whether an address is on the home network: a private IPv4 address the tunnel carries, in
// one of the home's ranges, not the tunnel's own.
func inside(c *conf.Config, ranges []netip.Prefix) func(netip.Addr) bool {
	own := c.LocalAddrs()
	return func(a netip.Addr) bool {
		return a.Is4() && a.IsPrivate() && c.Allows(a) && !slices.Contains(own, a) &&
			slices.ContainsFunc(ranges, func(p netip.Prefix) bool { return p.Contains(a) })
	}
}

// homeRanges are where the home network is, to tell a home name by its answer: the private ranges the
// tunnel config names (AllowedIPs, and its own Address's), and the /24 around each home server and the
// home DNS server. Not every private address: with a config that carries everything (0.0.0.0/0), a public
// name an app is handed that points at a private address (some-address.nip.io) would otherwise have
// the Q2's requests carried to that address on the home network.
func homeRanges(s settings.Settings, c *conf.Config, dns netip.AddrPort) []netip.Prefix {
	var out []netip.Prefix
	add := func(p netip.Prefix) {
		if p = p.Masked(); p.Addr().Is4() && privateRange(p) && !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	for _, peer := range c.Peers {
		for _, p := range peer.AllowedIPs {
			add(p)
		}
	}
	for _, p := range c.Addresses {
		add(p)
	}
	for _, h := range hosts(s, c, nil) {
		add(netip.PrefixFrom(h, 24))
	}
	if dns.IsValid() {
		add(netip.PrefixFrom(dns.Addr(), 24))
	}
	return out
}

// privateRanges are IPv4's: 10/8, 172.16/12, 192.168/16.
var privateRanges = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16")}

// privateRange is whether every address of p is private.
func privateRange(p netip.Prefix) bool {
	return slices.ContainsFunc(privateRanges, func(r netip.Prefix) bool { return r.Bits() <= p.Bits() && r.Contains(p.Addr()) })
}

// namesDialer is how the name server reaches the home DNS server: directly on a home Wi-Fi, through the
// tunnel away, and not at all while Home Tunnel is off or not set up.
func (a *App) namesDialer(mode Mode) dnsfwd.Dialer {
	switch mode {
	case Home:
		if a.Direct != nil {
			return a.Direct
		}
		var d net.Dialer
		return d.DialContext
	case Away:
		return a.Tun.Dial
	}
	return nil
}

// namesNow is home names on the network here (wifi: its name servers): what the page shows, and what the
// name server goes by (a.names), set here. It starts a look for the home DNS server when one is due.
func (a *App) namesNow(s settings.Settings, c *conf.Config, mode Mode, atHome bool, wifi []netip.AddrPort) Names {
	n := Names{On: !s.NamesOff}
	var home dnsfwd.Home
	defer func() {
		a.mu.Lock()
		a.names = home
		a.mu.Unlock()
	}()
	a.mu.Lock()
	dnsUp, dnsErr, known := a.dnsUp, a.dnsErr, len(a.kept.Names) > 0
	a.mu.Unlock()
	switch {
	case !n.On || a.ResolvPath == "" || a.DNSAddr == "":
		n.State = NamesOff
		return n
	case c == nil:
		n.State = NamesNotSetUp
		return n
	case !dnsUp:
		n.State, n.Problem = NamesFailed, dnsErr
		return n
	}
	dial := a.namesDialer(mode)
	home = dnsfwd.Home{Dial: dial}
	if s.HomeDNS.IsValid() {
		n.DNS, n.How = s.HomeDNS, HowSet
	} else {
		cands := candidates(s, c)
		a.look(cands, dial, atHome, mode == Away)
		a.mu.Lock()
		n.DNS, n.How, n.Tried = a.kept.Server, a.kept.How, a.find.tried
		looking := a.find.running
		a.mu.Unlock()
		if !n.DNS.IsValid() && looking && dial != nil {
			n.State = NamesLooking
		}
	}
	home.Server = n.DNS
	home.Inside = inside(c, homeRanges(s, c, n.DNS))
	a.mu.Lock()
	quiet := a.health.server == n.DNS && !a.health.ok
	a.mu.Unlock()
	switch {
	case n.State == NamesLooking:
	case dial == nil:
		n.State = NamesPaused
	case !n.DNS.IsValid():
		n.State = NamesNone
	case atHome && slices.Contains(wifi, n.DNS):
		n.State = NamesWifi
	default:
		n.State = NamesOn
		if quiet {
			n.Problem = "No answer from your home DNS server, " + n.DNS.Addr().String()
			if n.DNS.Port() != 53 {
				n.Problem = "No answer from your home DNS server, " + n.DNS.String()
			}
			if !atHome {
				n.Problem += ". If it answers only its own network, let it answer the tunnel's too"
			}
		}
	}
	// On, the Q2 asks the app; waiting for the home DNS server away from home too, while there are names
	// to keep from this Wi-Fi's name servers.
	n.Active = n.State == NamesOn || !atHome && known &&
		(n.State == NamesLooking || n.State == NamesNone || n.State == NamesPaused)
	return n
}

// look starts a look for the home DNS server when one is due: the places to look or the way to them
// changed, the server found stopped answering, or none is known and the wait since the last look is over.
// Through the tunnel (away), a look that finds none before the tunnel has shaken hands proves nothing: the
// server isn't taken as not answering, and the next look is lookFirst on.
func (a *App) look(cands []candidate, dial dnsfwd.Dialer, atHome, away bool) {
	if dial == nil || len(cands) == 0 {
		return
	}
	key := fmt.Sprint(atHome, cands)
	a.mu.Lock()
	f := &a.find
	now := a.now()
	forget := false
	if key != f.key {
		f.key, f.fails, f.next, f.again = key, 0, time.Time{}, true
		if a.kept.Server.IsValid() && !slices.ContainsFunc(cands, func(c candidate) bool { return c.Addr == a.kept.Server }) {
			a.kept.Server, a.kept.How = netip.AddrPort{}, ""
			forget = true
		}
	}
	start := !f.running && (f.again || !a.kept.Server.IsValid() && !now.Before(f.next))
	if start {
		f.running, f.again = true, false
	}
	a.mu.Unlock()
	if forget {
		a.saveKept()
	}
	if !start {
		return
	}
	a.looks.Add(1)
	go func() {
		defer a.looks.Done()
		found, ok := probe(cands, dial)
		shaken := !away || a.Tun.Status().Fresh(a.now())
		a.mu.Lock()
		f.running, f.tried = false, len(cands)
		changed := false
		if ok {
			f.fails = 0
			a.health = health{found.Addr, true}
			if found != (candidate{a.kept.Server, a.kept.How}) {
				a.kept.Server, a.kept.How = found.Addr, found.How
				changed = true
			}
		} else if !shaken {
			f.next = a.now().Add(lookFirst)
		} else {
			f.fails = min(f.fails+1, 10)
			f.next = a.now().Add(min(lookFirst<<(f.fails-1), lookMax))
			if a.kept.Server.IsValid() {
				a.health = health{a.kept.Server, false}
			}
		}
		a.mu.Unlock()
		if changed {
			a.logf("home DNS server: %v (%s)", found.Addr, found.How)
			a.saveKept()
		}
		a.Reconcile() // the page and resolv.conf catch up
	}()
}

// probe asks every candidate at once, and gives the best that answered as a name server.
func probe(cands []candidate, dial dnsfwd.Dialer) (candidate, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), lookFor)
	defer cancel()
	answered := make([]bool, len(cands))
	var wg sync.WaitGroup
	for i, c := range cands {
		wg.Add(1)
		go func() {
			defer wg.Done()
			answered[i] = dnsfwd.Probe(ctx, dial, c.Addr)
		}()
	}
	wg.Wait()
	for i, ok := range answered {
		if ok {
			return cands[i], true
		}
	}
	return candidate{}, false
}

// heard notes whether the home DNS server answered a question: one that stops answering is looked for
// again, at most every lookAgain, and the page says so.
func (a *App) heard(server netip.AddrPort, ok bool) {
	a.mu.Lock()
	changed := a.health != health{server, ok}
	a.health = health{server, ok}
	if !ok && server == a.kept.Server && a.now().Sub(a.find.againAt) >= lookAgain {
		a.find.again, a.find.againAt = true, a.now()
	}
	a.mu.Unlock()
	switch {
	case changed && ok:
		a.logf("home DNS server %v answers", server)
	case changed:
		a.logf("home DNS server %v didn't answer", server)
	}
}

// knownAt is where the home DNS server placed name last; nil when it didn't place it at home.
func (a *App) knownAt(name string) []netip.Addr {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.kept.Names[name].Addrs)
}

// knownHome is whether the home DNS server placed name at home before.
func (a *App) knownHome(name string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	_, ok := a.kept.Names[name]
	return ok
}

// Learn takes a name the home DNS server placed at home, and its addresses there: kept, and carried
// away from home like the home servers', until the server places it elsewhere or it goes unasked for
// nameKeep. A new address is on lo before the answer goes back to the asking app. A new name is taken
// at most learnBurst times in learnEvery, and, with nameCap kept, only in the place of one unasked for
// evictAfter, so names asked in a flood can't push out the ones in use; one not taken is answered as any
// other name (false).
func (a *App) Learn(name string, addrs []netip.Addr) bool {
	addrs = slices.DeleteFunc(slices.Clone(addrs), func(x netip.Addr) bool { return !loopback.Claimable(x) })
	slices.SortFunc(addrs, netip.Addr.Compare)
	addrs = slices.Compact(addrs)
	if len(addrs) > nameAddrs {
		addrs = addrs[:nameAddrs]
	}
	if name == "" || len(addrs) == 0 {
		return false
	}
	a.mu.Lock()
	before := a.knownAddrsLocked()
	now := a.now()
	k, had := a.kept.Names[name]
	if !had && !a.roomLocked(now) {
		a.mu.Unlock()
		return false
	}
	save := !had || !slices.Equal(k.Addrs, addrs) || now.Sub(k.Seen) >= seenEvery
	if save {
		if a.kept.Names == nil {
			a.kept.Names = map[string]knownName{}
		}
		a.kept.Names[name] = knownName{addrs, now}
		a.trimLocked()
	}
	fresh := slices.ContainsFunc(addrs, func(x netip.Addr) bool { return !slices.Contains(before, x) })
	here := a.lastHere
	a.mu.Unlock()
	if save {
		a.saveKept()
	}
	if fresh {
		a.reconcile(here, true)
	}
	return true
}

// Learning new names: at most learnBurst in learnEvery, and with nameCap kept, a new one only in the
// place of one unasked for evictAfter.
const (
	learnBurst = 8
	learnEvery = 10 * time.Minute
	evictAfter = 7 * 24 * time.Hour
)

// roomLocked is whether a new name may be taken now, making room for it when one may go.
func (a *App) roomLocked(now time.Time) bool {
	a.learnedAt = slices.DeleteFunc(a.learnedAt, func(t time.Time) bool { return now.Sub(t) >= learnEvery })
	if len(a.learnedAt) >= learnBurst {
		return false
	}
	if len(a.kept.Names) >= nameCap {
		var oldest string
		for n, k := range a.kept.Names {
			if oldest == "" || k.Seen.Before(a.kept.Names[oldest].Seen) {
				oldest = n
			}
		}
		if now.Sub(a.kept.Names[oldest].Seen) < evictAfter {
			return false
		}
		delete(a.kept.Names, oldest)
	}
	a.learnedAt = append(a.learnedAt, now)
	return true
}

// Unlearn forgets a name the home DNS server no longer places at home.
func (a *App) Unlearn(name string) {
	a.mu.Lock()
	_, had := a.kept.Names[name]
	delete(a.kept.Names, name)
	a.mu.Unlock()
	if had {
		a.saveKept()
	}
}

// ForgetName forgets a name on the page's say: the next time it's asked, the home DNS server places it
// again.
func (a *App) ForgetName(name string) error {
	if !a.knownHome(name) {
		return errors.New("No such name")
	}
	a.Unlearn(name)
	a.Reconcile()
	return nil
}

// trimLocked drops the names unasked for nameKeep, and past nameCap the ones asked longest ago; whether
// it dropped any.
func (a *App) trimLocked() bool {
	dropped := false
	now := a.now()
	for n, k := range a.kept.Names {
		if now.Sub(k.Seen) > nameKeep {
			delete(a.kept.Names, n)
			dropped = true
		}
	}
	for len(a.kept.Names) > nameCap {
		var oldest string
		for n, k := range a.kept.Names {
			if oldest == "" || k.Seen.Before(a.kept.Names[oldest].Seen) {
				oldest = n
			}
		}
		delete(a.kept.Names, oldest)
		dropped = true
	}
	return dropped
}

func (a *App) knownAddrsLocked() []netip.Addr {
	var out []netip.Addr
	for _, k := range a.kept.Names {
		for _, x := range k.Addrs {
			if !slices.Contains(out, x) {
				out = append(out, x)
			}
		}
	}
	slices.SortFunc(out, netip.Addr.Compare)
	return out
}

// knownNow drops the names past their time and gives the rest, by name, and all their addresses.
func (a *App) knownNow() ([]KnownName, []netip.Addr) {
	a.mu.Lock()
	dropped := a.trimLocked()
	var names []KnownName
	for n, k := range a.kept.Names {
		names = append(names, KnownName{n, slices.Clone(k.Addrs)})
	}
	addrs := a.knownAddrsLocked()
	a.mu.Unlock()
	if dropped {
		a.saveKept()
	}
	slices.SortFunc(names, func(x, y KnownName) int { return strings.Compare(x.Name, y.Name) })
	return names, addrs
}

// loadKept reads namesFile; a missing or unreadable one is nothing kept.
func (a *App) loadKept() {
	var k kept
	b, err := safefile.Read(filepath.Join(a.Dir, namesFile), 64<<10)
	if err != nil || json.Unmarshal(b, &k) != nil {
		k = kept{}
	}
	if !k.Server.Addr().Is4() || k.Server.Port() == 0 {
		k.Server, k.How = netip.AddrPort{}, ""
	}
	for n, x := range k.Names {
		x.Addrs = slices.DeleteFunc(x.Addrs, func(y netip.Addr) bool { return !loopback.Claimable(y) })
		if n == "" || len(x.Addrs) == 0 || len(x.Addrs) > nameAddrs {
			delete(k.Names, n)
			continue
		}
		k.Names[n] = x
	}
	a.mu.Lock()
	a.kept = k
	a.trimLocked()
	a.mu.Unlock()
}

// saveKept writes namesFile.
func (a *App) saveKept() {
	a.saveMu.Lock()
	defer a.saveMu.Unlock()
	a.mu.Lock()
	b, err := json.MarshalIndent(a.kept, "", "  ")
	a.mu.Unlock()
	if err != nil {
		return
	}
	path := filepath.Join(a.Dir, namesFile)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		a.logf("home names: %v", err)
		return
	}
	if err := writeWhole(path, string(b)+"\n"); err != nil {
		a.logf("home names: %v", err)
	}
}

// forgetKept forgets everything home names found: a forgotten tunnel config's home may be another.
func (a *App) forgetKept() {
	a.mu.Lock()
	a.kept, a.find, a.health = kept{}, finder{}, health{}
	a.mu.Unlock()
	a.saveKept()
}
