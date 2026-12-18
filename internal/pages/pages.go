// Package pages draws the app's page on the Q2 (q2-pod docs/librespot.md, Q2SPOT/1). Everything is on
// the first page, in the order it is used: the switch and what the tunnel is doing, Check Connection,
// the home servers and their ports, the home Wi-Fis, then the settings. A row with › opens one page, a
// list or a choice, and nothing opens further. Q2 Pod draws every row in the user's theme.
//
// Rows that can be removed (a server added here, a saved Wi-Fi) take Q2 Pod's hold menu: Play/Pause held
// on one offers Remove or Forget (caps word options), as everywhere on the Q2; Centre on them does
// nothing, as an info row's. Firmware without the menu removes on a second hold.
package pages

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"q2-tunnel/internal/app"
	"q2-tunnel/internal/conf"
	"q2-tunnel/internal/q2spot"
	"q2-tunnel/internal/settings"
	"q2-tunnel/internal/store"
)

// App is what the pages read of the running app and ask of it: internal/app's App.
type App interface {
	View() app.View
	SetOn(bool) error
	Import(name string) (string, error)
	Forget() error
	AddHost(string) (string, error)
	RemoveHost(netip.Addr) error
	AddHome() (string, error)
	RemoveHome(int) error
	SetPorts(string) error
	SetMTU(int) error
	Check(context.Context) ([]app.Probe, string)
	WifiHoldStatus() (string, time.Duration)
	SetWifiHold(string) error
}

// Deps are the pages' ties to the app.
type Deps struct {
	App     App
	Dir     string        // the app's card folder; the card is the folder above it
	Stop    func()        // ends the app, after the reply has gone
	Caps    func() string // the firmware's /tmp/q2-addon.caps (FirmwareCaps when nil)
	Now     func() time.Time
	Version string
}

// FirmwareCaps reads the words Q2 Pod writes for card apps: what its pages can draw.
func FirmwareCaps() string {
	b, _ := os.ReadFile("/tmp/q2-addon.caps")
	return string(b)
}

func has(caps, word string) bool { return slices.Contains(strings.Fields(caps), word) }

// toggle is an on/off row: a switch where the firmware draws them (caps: switch), else an action row
// whose subtitle says On or Off. From q2-tailscale (MIT).
func toggle(caps, uri, title string, on bool) q2spot.Row {
	if has(caps, "switch") {
		return q2spot.Row{Kind: "switch", URI: uri, Title: title, Subtitle: map[bool]string{true: "on", false: "off"}[on]}
	}
	return q2spot.Row{Kind: "action", URI: uri, Title: title, Subtitle: onOff(on)}
}

func onOff(on bool) string {
	if on {
		return "On"
	}
	return "Off"
}

func ok(rows ...q2spot.Row) q2spot.Reply { return q2spot.Reply{Status: "ok", Rows: rows} }
func say(msg string) q2spot.Reply        { return q2spot.Reply{Status: "ok", Message: msg} }
func fail(err error) q2spot.Reply        { return q2spot.Reply{Status: "error", Message: err.Error()} }
func info(title, sub string) q2spot.Row  { return q2spot.Row{Kind: "info", Title: title, Subtitle: sub} }
func list(uri, title, sub string) q2spot.Row {
	return q2spot.Row{Kind: "list", URI: uri, Title: title, Subtitle: sub}
}

// options is a reply that offers rows as Q2 Pod's hold menu over the page.
func options(rows ...q2spot.Row) q2spot.Reply {
	return q2spot.Reply{Status: "ok", Message: "options", Rows: rows}
}

// confirmFor is how long a first press or hold of something that deletes waits for the second.
const confirmFor = 10 * time.Second

// Handler answers the page's requests.
func Handler(d Deps) q2spot.Handler {
	if d.Caps == nil {
		d.Caps = FirmwareCaps
	}
	if d.Now == nil {
		d.Now = time.Now
	}
	var mu sync.Mutex
	armed := map[string]time.Time{}
	// confirm is whether key's press is the second within confirmFor; a first press arms it.
	confirm := func(key string) bool {
		mu.Lock()
		defer mu.Unlock()
		now := d.Now()
		if at, ok := armed[key]; ok && now.Sub(at) <= confirmFor {
			delete(armed, key)
			return true
		}
		armed[key] = now
		return false
	}
	removeHost := func(h netip.Addr) q2spot.Reply {
		if err := d.App.RemoveHost(h); err != nil {
			return fail(err)
		}
		return say("Removed " + h.String())
	}
	removeHome := func(i int) q2spot.Reply {
		if err := d.App.RemoveHome(i); err != nil {
			return fail(err)
		}
		return say("Forgotten")
	}
	return func(op string, args []string) q2spot.Reply {
		arg := func(i int) string {
			if i < len(args) {
				return args[i]
			}
			return ""
		}
		switch op {
		case "menu":
			return menu(d.App, d.Caps(), d.Dir, d.Now(), d.Version)
		case "power":
			on := settings.Load(d.Dir).Off // pressed: the other way
			if err := d.App.SetOn(on); err != nil {
				return fail(err)
			}
			return say("Home Tunnel " + strings.ToLower(onOff(on)))
		case "check":
			ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
			defer cancel()
			return checkPage(d.App.Check(ctx))
		case "setup":
			return setup(filepath.Dir(d.Dir))
		case "import":
			msg, err := d.App.Import(arg(0))
			if err != nil {
				return fail(fmt.Errorf("Can't use %s: %v", arg(0), err))
			}
			return say(msg)
		case "hosts":
			return hostsPage(d.App.View(), settings.Load(d.Dir))
		case "addhost":
			msg, err := d.App.AddHost(arg(0))
			if err != nil {
				return fail(err)
			}
			return say(msg)
		case "hostopts": // Play/Pause held on a server added here
			h, err := netip.ParseAddr(arg(0))
			if err != nil {
				return say("No such address")
			}
			if has(d.Caps(), "options") {
				return options(q2spot.Row{Kind: "action", URI: "rmhost", Title: "Remove", Context: h.String()})
			}
			if !confirm("rmhost " + h.String()) {
				return say("Hold again to remove " + h.String())
			}
			return removeHost(h)
		case "rmhost": // Remove, picked in the hold menu
			h, err := netip.ParseAddr(arg(0))
			if err != nil {
				return say("No such address")
			}
			return removeHost(h)
		case "homes":
			return homesPage(d.App.View(), settings.Load(d.Dir))
		case "addhome":
			msg, err := d.App.AddHome()
			if err != nil {
				return fail(err)
			}
			return say(msg)
		case "homeopts": // Play/Pause held on a saved Wi-Fi
			i, err := strconv.Atoi(arg(0))
			if err != nil {
				return say("No such Wi-Fi")
			}
			if has(d.Caps(), "options") {
				return options(q2spot.Row{Kind: "action", URI: "rmhome", Title: "Forget", Context: arg(0)})
			}
			if !confirm("rmhome " + arg(0)) {
				return say("Hold again to forget it")
			}
			return removeHome(i)
		case "rmhome": // Forget, picked in the hold menu
			i, err := strconv.Atoi(arg(0))
			if err != nil {
				return say("No such Wi-Fi")
			}
			return removeHome(i)
		case "autostart":
			on := !settings.AutoStart(d.Dir)
			if err := settings.SetAutoStart(d.Dir, on); err != nil {
				return fail(err)
			}
			if on {
				return say("Starts with Wi-Fi")
			}
			return say("Starts when you open it")
		case "setports":
			if err := d.App.SetPorts(arg(0)); err != nil {
				return fail(err)
			}
			return say("Ports saved")
		case "mtu":
			return mtuPage(d.App.View(), settings.Load(d.Dir))
		case "setmtu":
			mtu, err := strconv.Atoi(arg(0))
			if err != nil {
				return say("No such packet size")
			}
			if err := d.App.SetMTU(mtu); err != nil {
				return fail(err)
			}
			if mtu == 0 {
				return say("Packet size: automatic")
			}
			return say("Packet size: " + arg(0))
		case "wifihold":
			return wifiHoldPage(d.App)
		case "setwifihold":
			if err := d.App.SetWifiHold(arg(0)); err != nil {
				return fail(err)
			}
			switch arg(0) {
			case "30m":
				return say("Keeping Wi-Fi on for 30 minutes")
			case "1h":
				return say("Keeping Wi-Fi on for 1 hour")
			case "always":
				return say("Keeping Wi-Fi on always")
			}
			return say("Keep Wi-Fi On off")
		case "config":
			return configPage(d.App.View())
		case "forget":
			if !confirm("forget") {
				return say("Press again to forget the config")
			}
			if err := d.App.Forget(); err != nil {
				return fail(err)
			}
			return say("Config forgotten")
		case "about":
			return about(d.Version)
		case "stop":
			go func() { time.Sleep(20 * time.Millisecond); d.Stop() }() // after the reply
			return ok()
		}
		return q2spot.Reply{Status: "unsupported"}
	}
}

// ago says how long since t, for the status row.
func ago(now, t time.Time) string {
	d := now.Sub(t)
	switch {
	case d < 2*time.Second:
		return "just now"
	case d < time.Minute:
		return fmt.Sprintf("%d s ago", int(d/time.Second))
	default:
		return fmt.Sprintf("%d min ago", int(d/time.Minute))
	}
}

// servers are the home servers: the config's own (its /32 AllowedIPs), then the ones added here.
func servers(v app.View, s settings.Settings) (own, added []netip.Addr) {
	if v.Config != nil {
		own = v.Config.Hosts()
	}
	for _, h := range s.Hosts {
		if !slices.Contains(own, h) {
			added = append(added, h)
		}
	}
	return own, added
}

// status is the row under the switch: what the app is doing, or until it's set up, what to do next.
func status(v app.View, s settings.Settings, now time.Time) q2spot.Row {
	st := v.Tunnel
	own, added := servers(v, s)
	switch {
	case v.ConfigErr != "":
		return info("Can't read the saved config", v.ConfigErr)
	case v.Mode == app.NotSetUp:
		return info("Not set up", "Copy your tunnel's .conf file to the card, then Set Up below")
	case v.Mode == app.Off:
		return info("Off", "Apps reach your home servers only at home")
	case len(own)+len(added) == 0:
		return info("Almost set up", "Next: add your home server's address under Home Servers")
	case v.Mode == app.Home:
		return info("At home", "Apps reach your home servers directly")
	case st.ResolveErr != "" && !st.Fresh(now):
		return info("Can't find your home server", st.ResolveErr)
	case !st.Fresh(now) && st.Tx > 0:
		return info("No answer from home", "Check the server's address and that its port is open")
	}
	row := info("Connecting…", "")
	if st.Fresh(now) {
		row = info("Connected", "Last handshake "+ago(now, st.LastHandshake))
	}
	if len(s.Homes) == 0 {
		row.Subtitle = "Next: at home, choose Home Wi-Fi below"
	}
	return row
}

// menu is the app's one page, asked again every 2 s while on screen (Q2 Pod waits while a field's box
// is open).
func menu(a App, caps, dir string, now time.Time, version string) q2spot.Reply {
	v, s := a.View(), settings.Load(dir)
	r := q2spot.Reply{Status: "ok", Message: "refresh"}
	r.Rows = append(r.Rows, toggle(caps, "power", "Home Tunnel", !s.Off), status(v, s, now))
	if v.Where == store.Card {
		r.Rows = append(r.Rows, info("Warning: config kept on the SD card",
			"The Q2's internal storage didn't take it: anyone with the card can use your tunnel"))
	}
	for _, p := range v.Problems {
		r.Rows = append(r.Rows, info("Problem", p))
	}
	if v.Config == nil {
		r.Rows = append(r.Rows, list("setup", "Set Up", "Choose your .conf file on the card"))
	}

	ports := field("setports", "Extra Ports:", portList(s.Ports), caps)
	if len(s.Ports) == 0 {
		ports.Subtitle = "None: web and music servers' usual ports go anyway"
	}
	r.Rows = append(r.Rows,
		list("check", "Check Connection", "Tries each server on each port"),
		list("hosts", "Home Servers", serversLabel(v, s)),
		ports,
		list("homes", "Home Wi-Fi", homesLabel(v, s)),
		toggle(caps, "autostart", "Start with Wi-Fi", settings.AutoStart(dir)))
	if has(caps, "wifihold") {
		mode, left := a.WifiHoldStatus()
		r.Rows = append(r.Rows, list("wifihold", "Keep Wi-Fi On", wifiHoldLabel(mode, left)))
	}
	endpoint := "Not set up"
	if v.Config != nil {
		endpoint = v.Config.Peers[0].Endpoint
	}
	r.Rows = append(r.Rows,
		list("mtu", "Packet Size", mtuLabel(v.MTU, s.MTU)),
		list("config", "Tunnel Config", endpoint),
		list("about", "About", version))
	return r
}

// field is a row the user types into; where Q2 Pod opens the box with the value (caps fieldtext), it
// does, so a list is edited rather than typed again.
func field(uri, title, value, caps string) q2spot.Row {
	row := q2spot.Row{Kind: "field", URI: uri, Title: title, Subtitle: value}
	if has(caps, "fieldtext") && value != "" {
		row.Position = strings.ReplaceAll(value, " ", "")
	}
	return row
}

func portList(ports []uint16) string {
	ps := make([]string, len(ports))
	for i, p := range ports {
		ps[i] = strconv.Itoa(int(p))
	}
	return strings.Join(ps, ", ")
}

// serversLabel is Home Servers' subtitle: the first address and how many more, and away from home how
// many can't go through the tunnel on this Wi-Fi.
func serversLabel(v app.View, s settings.Settings) string {
	own, added := servers(v, s)
	all := append(own, added...)
	if len(all) == 0 {
		return "Add your server's address"
	}
	label := all[0].String()
	if len(all) > 1 {
		label += fmt.Sprintf(" and %d more", len(all)-1)
	}
	if v.Mode == app.Away && len(v.Skipped) > 0 {
		label += fmt.Sprintf(" · %d not through the tunnel here", len(v.Skipped))
	}
	return label
}

// homesLabel is Home Wi-Fi's subtitle: the saved home the Q2 is on, else the saved ones, else none.
func homesLabel(v app.View, s settings.Settings) string {
	name := func(n string) string {
		if n == "" {
			return "A Wi-Fi without a name"
		}
		return n
	}
	for _, h := range s.Homes {
		if h.Same(v.Here.Network) {
			return name(h.SSID) + " · on it now"
		}
	}
	switch len(s.Homes) {
	case 0:
		return "Not set: choose it at home"
	case 1:
		return name(s.Homes[0].SSID)
	}
	return fmt.Sprintf("%s and %d more", name(s.Homes[0].SSID), len(s.Homes)-1)
}

// checkPage is Check Connection's answer: how the servers were tried, then each address and port, the
// ones that answered first.
func checkPage(probes []app.Probe, msg string) q2spot.Reply {
	n := 0
	for _, p := range probes {
		if p.OK {
			n++
		}
	}
	head := info(msg, "")
	if probes != nil {
		head.Subtitle = fmt.Sprintf("%d of %d answer", n, len(probes))
	}
	rows := []q2spot.Row{head}
	for _, answered := range []bool{true, false} {
		for _, p := range probes {
			if p.OK == answered && len(rows) < q2spot.MaxRows {
				rows = append(rows, info(p.AddrPort.String(), map[bool]string{true: "Answers", false: "No answer"}[answered]))
			}
		}
	}
	return ok(rows...)
}

// setup lists the .conf files in the card's top folder.
func setup(root string) q2spot.Reply {
	var rows []q2spot.Row
	for _, name := range store.Candidates(root) {
		rows = append(rows, q2spot.Row{Kind: "action", URI: "import", Title: name,
			Subtitle: "Use this one. It's then deleted from the card", Context: name})
	}
	if rows == nil {
		return ok(info("No .conf file on the card", "Copy the file your tunnel server made for this Q2 to the card's top folder"))
	}
	return ok(rows...)
}

// reach says how a home server is reached on the Wi-Fi the Q2 is on now.
func reach(v app.View, h netip.Addr) string {
	switch v.Mode {
	case app.NotSetUp:
		return "Set up the tunnel first"
	case app.Off:
		return "Home Tunnel is off"
	case app.Home:
		return "Reached directly here"
	}
	if slices.Contains(v.Claimed, h) {
		return "Through the tunnel here"
	}
	for _, k := range v.Skipped {
		if k.Addr == h {
			return k.Why
		}
	}
	return ""
}

// hostsPage is the home servers, each with how it is reached here: the config's own, then the ones
// added here (Play/Pause held removes one), a field to add one, and the ports every one is reached on.
func hostsPage(v app.View, s settings.Settings) q2spot.Reply {
	own, added := servers(v, s)
	var rows []q2spot.Row
	for _, h := range own {
		rows = append(rows, info(h.String(), reach(v, h)+" · from your tunnel config"))
	}
	for _, h := range added {
		rows = append(rows, q2spot.Row{Kind: "info", Title: h.String(), Subtitle: reach(v, h),
			Context: h.String(), Position: "hostopts"})
	}
	rows = append(rows,
		q2spot.Row{Kind: "field", URI: "addhost", Title: "Add Address:", Subtitle: "As your apps use it at home, such as 192.168.1.50"},
		info("Ports Carried", portList(s.AllPorts())))
	if len(added) > 0 {
		rows = append(rows, info("To remove an address", "Hold Play/Pause on it"))
	}
	return ok(rows...)
}

// homesPage is the Wi-Fi the Q2 is on now, a row to save it as home, and the saved ones (Play/Pause held
// forgets one).
func homesPage(v app.View, s settings.Settings) q2spot.Reply {
	name := v.Here.SSID
	if name == "" {
		name = "Its name can't be read yet"
	}
	rows := []q2spot.Row{info("This Wi-Fi", name)}
	if v.Here.Gateway != "" && s.IsHome(v.Here.Network) {
		rows = append(rows, info("This is a home Wi-Fi", "Apps go straight to your servers here"))
	} else {
		rows = append(rows, q2spot.Row{Kind: "action", URI: "addhome", Title: "This Is My Home Wi-Fi", Subtitle: "Press it only at home"})
	}
	for i, h := range s.Homes {
		title := h.SSID
		if title == "" {
			title = "A Wi-Fi without a name"
		}
		sub := "Router " + h.Gateway
		if h.Same(v.Here.Network) {
			sub += " · on it now"
		}
		rows = append(rows, q2spot.Row{Kind: "info", Title: title, Subtitle: sub, Context: strconv.Itoa(i), Position: "homeopts"})
	}
	if len(s.Homes) > 0 {
		rows = append(rows, info("To forget one", "Hold Play/Pause on it"))
	}
	return ok(rows...)
}

// mtuLabel is Packet Size's subtitle: the size in use, and whether it was chosen or is Automatic.
func mtuLabel(using, chosen int) string {
	switch {
	case chosen != 0:
		return strconv.Itoa(chosen)
	case using != 0:
		return "Automatic · " + strconv.Itoa(using)
	}
	return "Automatic"
}

// mtuPage is Packet Size's choices, the one in use ticked. Automatic is the config's size, 1280 at most,
// which fits mobile data; the others are for a network that needs another.
func mtuPage(v app.View, s settings.Settings) q2spot.Reply {
	auto := conf.MaxMTU
	if v.Config != nil {
		auto = v.Config.PacketSize()
	}
	notes := map[int]string{
		0:    strconv.Itoa(auto) + ": fits mobile data and phone hotspots",
		1420: "Your server's usual size. It can stall on mobile data",
		1200: "For a network where Automatic still stalls",
	}
	var rows []q2spot.Row
	for _, size := range append([]int{0}, settings.PacketSizes...) {
		title := strconv.Itoa(size)
		if size == 0 {
			title = "Automatic"
		}
		if size == s.MTU {
			title = "✓ " + title
		}
		rows = append(rows, q2spot.Row{Kind: "action", URI: "setmtu", Title: title, Subtitle: notes[size], Context: strconv.Itoa(size)})
	}
	rows = append(rows, info("Changing it reconnects the tunnel", "Away from home, music may stop for a moment"))
	return ok(rows...)
}

func wifiHoldLabel(mode string, left time.Duration) string {
	switch mode {
	case "always":
		return "Always"
	case "30m", "1h":
		return fmt.Sprintf("%dm left", max(1, int((left+time.Minute-1)/time.Minute)))
	}
	return "Off"
}

func wifiHoldPage(a App) q2spot.Reply {
	cur, left := a.WifiHoldStatus()
	var rows []q2spot.Row
	for _, o := range []struct{ mode, title, sub string }{
		{"off", "Off", "Smart Wi-Fi turns Wi-Fi off when nothing uses it"},
		{"30m", "30 Minutes", ""},
		{"1h", "1 Hour", ""},
		{"always", "Always", "While Home Tunnel runs"},
	} {
		title, sub := o.title, o.sub
		if o.mode == cur {
			title = "✓ " + title
			if left > 0 {
				sub = wifiHoldLabel(cur, left)
			}
		}
		rows = append(rows, q2spot.Row{Kind: "action", URI: "setwifihold", Title: title, Subtitle: sub, Context: o.mode})
	}
	return ok(rows...)
}

// configPage shows the kept config, without its keys, and replaces or forgets it.
func configPage(v app.View) q2spot.Reply {
	c := v.Config
	if c == nil {
		return ok(info("No config", "Choose your .conf file on the card"), list("setup", "Set Up", ""))
	}
	addrs := make([]string, len(c.Addresses))
	for i, a := range c.Addresses {
		addrs[i] = a.String()
	}
	var allowed []string
	for _, p := range c.Peers {
		for _, r := range p.AllowedIPs {
			allowed = append(allowed, r.String())
		}
	}
	where := "The Q2's internal storage"
	if v.Where == store.Card {
		where = "The SD card"
	}
	rows := []q2spot.Row{info("Home Server", c.Peers[0].Endpoint)}
	if len(c.Peers) > 1 {
		rows = append(rows, info("Other Servers", strconv.Itoa(len(c.Peers)-1)))
	}
	psk := "No: your server can add one for each client"
	if slices.ContainsFunc(c.Peers, func(p conf.Peer) bool { return p.PresharedKey != nil }) {
		psk = "Yes: a second key, against future attacks on the first"
	}
	rows = append(rows,
		info("This Q2 in the Tunnel", strings.Join(addrs, ", ")),
		info("Carried", strings.Join(allowed, ", ")),
		info("Preshared Key", psk),
		info("Kept In", where))
	if s := keepalive(c); s > 0 {
		rows = append(rows, info(fmt.Sprintf("Keepalive every %d s", s), "Keeps the tunnel open while idle, at some cost in battery"))
	}
	rows = append(rows,
		list("setup", "Replace Config", "From a .conf file on the card"),
		q2spot.Row{Kind: "action", URI: "forget", Title: "Forget Config", Subtitle: "Press twice"})
	return ok(rows...)
}

// keepalive is the shortest PersistentKeepalive of the peers, 0 when none has one.
func keepalive(c *conf.Config) int {
	n := 0
	for _, p := range c.Peers {
		if p.Keepalive > 0 && (n == 0 || p.Keepalive < n) {
			n = p.Keepalive
		}
	}
	return n
}

// about is the app's version and credits; the full notices are in LICENSES.txt beside it.
func about(version string) q2spot.Reply {
	return ok(
		info("Version", version),
		info("Thanks — js-surya", "Its plumbing, from q2-tailscale"),
		info("Thanks — DiamondBond", "& the Q2 Pod community"),
		info("Licences", ".tunnel/LICENSES.txt"))
}
