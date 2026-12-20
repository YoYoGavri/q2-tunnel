// Package arpguard keeps the Q2 from answering ARP on its Wi-Fi for the home addresses the app puts on
// lo. Linux answers ARP for any of its addresses on any interface by default, so with 192.168.1.50 on
// lo, the Q2 would claim 192.168.1.50 on a café's Wi-Fi too, taking traffic meant for whichever device
// has it there. While the guard is on, net.ipv4.conf.all.arp_ignore is 1 (answer only for addresses on
// the interface asked) and arp_announce 2 (ask with the interface's own address), the values before
// kept in a file in RAM so a killed run's are put back at the next start. That file is in /tmp, where any
// app can leave one: it is written never through a link and read back only when it is root's alone
// (internal/safefile), and only the values a Q2 has before a guard are put back (arp_ignore 0 to 3,
// arp_announce 0 to 2). Any other is left as the guard set it, which is safe: the Q2 still answers ARP for
// its Wi-Fi address (arp_ignore 8 would cut it off its Wi-Fi).
package arpguard

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"q2-tunnel/internal/safefile"
)

// Guard is the two settings.
type Guard struct {
	Dir  string // /proc/sys/net/ipv4/conf/all when ""
	Save string // where the values before are kept while on; /tmp/q2-tunnel.arp when ""
	on   bool
}

var want = map[string]int{"arp_ignore": 1, "arp_announce": 2}

// restorable is the most of each setting put back.
var restorable = map[string]int{"arp_ignore": 3, "arp_announce": 2}

func (g *Guard) dir() string {
	if g.Dir == "" {
		return "/proc/sys/net/ipv4/conf/all"
	}
	return g.Dir
}

func (g *Guard) save() string {
	if g.Save == "" {
		return "/tmp/q2-tunnel.arp"
	}
	return g.Save
}

// Set turns the guard on or off. On does nothing when it's on already. Off puts back any values saved,
// this run's or an earlier one's: a run that stopped away from home leaves the guard on with the home
// addresses it kept on lo (internal/app), for the next run to take over or put back.
func (g *Guard) Set(on bool) error {
	if !on {
		g.on = false
		return g.Recover()
	}
	if g.on {
		return nil
	}
	if _, err := safefile.ReadOwn(g.save(), 256); err != nil { // a killed run's values stay the ones to go back to
		var b strings.Builder
		for _, k := range []string{"arp_ignore", "arp_announce"} {
			v, err := os.ReadFile(filepath.Join(g.dir(), k))
			if err != nil {
				return err
			}
			b.WriteString(k + "=" + strings.TrimSpace(string(v)) + "\n")
		}
		if err := safefile.WriteFile(g.save(), []byte(b.String()), 0o600); err != nil {
			return err
		}
	}
	for k, v := range want {
		path := filepath.Join(g.dir(), k)
		cur, err := os.ReadFile(path)
		if n, perr := strconv.Atoi(strings.TrimSpace(string(cur))); err == nil && perr == nil && n >= v {
			continue // as strict already
		}
		if err := os.WriteFile(path, []byte(strconv.Itoa(v)+"\n"), 0o644); err != nil {
			return err
		}
	}
	g.on = true
	return nil
}

// Recover puts back the values a guard saved, this run's or a killed one's, and forgets them.
func (g *Guard) Recover() error {
	b, err := safefile.ReadOwn(g.save(), 256)
	if errors.Is(err, safefile.ErrNotOurs) { // not ours to go by (someone else's, a link): dropped
		os.Remove(g.save())
		return nil
	}
	if err != nil {
		return nil // nothing saved
	}
	var first error
	for _, line := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(line, "=")
		most, known := restorable[k]
		if !ok || !known {
			continue
		}
		if n, err := strconv.Atoi(v); err != nil || n < 0 || n > most || v != strconv.Itoa(n) {
			continue
		}
		if err := os.WriteFile(filepath.Join(g.dir(), k), []byte(v+"\n"), 0o644); err != nil && first == nil {
			first = err
		}
	}
	if first == nil {
		os.Remove(g.save())
	}
	return first
}
