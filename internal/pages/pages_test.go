package pages

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"q2-tunnel/internal/app"
	"q2-tunnel/internal/conf"
	"q2-tunnel/internal/homenet"
	"q2-tunnel/internal/q2spot"
	"q2-tunnel/internal/settings"
	"q2-tunnel/internal/store"
	"q2-tunnel/internal/tunnel"
)

type fakeApp struct {
	view     app.View
	removed  []netip.Addr
	forgot   []int
	config   bool // Forget Config done
	mtu      *int
	probes   []app.Probe
	checkMsg string
	dns      *string
	namesOn  *bool
	forgot2  []string // names forgotten
	keep     *string
	plain    string   // Import's PlainText reason: neither internal storage nor Vault takes it
	onCard   []string // configs kept on the card in plain text, the user agreeing
}

func (f *fakeApp) View() app.View      { return f.view }
func (f *fakeApp) SetOn(on bool) error { return nil }
func (f *fakeApp) Import(name string) (string, error) {
	if f.plain != "" {
		return "", &store.PlainText{Why: f.plain}
	}
	return "Set up: " + name + " deleted from the card", nil
}
func (f *fakeApp) ImportOnCard(name string) (string, error) {
	f.onCard = append(f.onCard, name)
	return "Set up: " + name + " deleted from the card", nil
}
func (f *fakeApp) Forget() (string, error)          { f.config = true; return "Config forgotten", nil }
func (f *fakeApp) AddHost(s string) (string, error) { return "Added " + s, nil }
func (f *fakeApp) RemoveHost(h netip.Addr) error    { f.removed = append(f.removed, h); return nil }
func (f *fakeApp) AddHome() (string, error)         { return "Saved as a home Wi-Fi", nil }
func (f *fakeApp) RemoveHome(i int) error           { f.forgot = append(f.forgot, i); return nil }
func (f *fakeApp) SetPorts(string) error            { return nil }
func (f *fakeApp) SetMTU(m int) error               { f.mtu = &m; return nil }
func (f *fakeApp) SetHomeDNS(t string) (string, error) {
	f.dns = &t
	return "Home DNS saved", nil
}
func (f *fakeApp) SetNamesOn(on bool) error     { f.namesOn = &on; return nil }
func (f *fakeApp) ForgetName(name string) error { f.forgot2 = append(f.forgot2, name); return nil }
func (f *fakeApp) SetKeepalive(m string) error  { f.keep = &m; return nil }
func (f *fakeApp) Check(context.Context) ([]app.Probe, string) {
	return f.probes, f.checkMsg
}
func (f *fakeApp) WifiHoldStatus() (string, time.Duration) { return "off", 0 }
func (f *fakeApp) SetWifiHold(string) error                { return nil }

const cfgText = "[Interface]\nPrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\nAddress = 10.8.0.2/24\n" +
	"[Peer]\nPublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=\nEndpoint = home.example.org:51820\n" +
	"AllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 25\n"

// the firmware's words in these tests: everything the pages use
const allCaps = "switch fieldtext wifihold options"

var (
	home = homenet.Network{SSID: "Home", Gateway: "aa:bb:cc:dd:ee:ff"}
	cafe = homenet.Network{SSID: "Cafe", Gateway: "11:22:33:44:55:66"}
	nas  = netip.MustParseAddr("192.168.1.20")
)

type rig struct {
	app *fakeApp
	h   q2spot.Handler
	dir string
	now *time.Time
}

func newRig(t *testing.T, v app.View, caps string, s settings.Settings) rig {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, ".tunnel")
	os.MkdirAll(dir, 0o755)
	os.WriteFile(filepath.Join(dir, "q2app"), []byte("name=Home Tunnel\nrow=network\nwifi=1\nroot=1\n"), 0o644)
	settings.Save(dir, s)
	now := time.Unix(10000, 0)
	f := &fakeApp{view: v}
	h := Handler(Deps{App: f, Dir: dir, Stop: func() {}, Caps: func() string { return caps },
		Now: func() time.Time { return now }, Version: "q2-v0.1"})
	return rig{f, h, dir, &now}
}

func cfg(t *testing.T) *conf.Config {
	t.Helper()
	c, err := conf.Parse(cfgText)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func titles(r q2spot.Reply) []string {
	var s []string
	for _, row := range r.Rows {
		s = append(s, row.Title)
	}
	return s
}

func lines(r q2spot.Reply) string {
	var s []string
	for _, row := range r.Rows {
		s = append(s, row.Title+"|"+row.Subtitle)
	}
	return strings.Join(s, "\n")
}

func row(t *testing.T, r q2spot.Reply, title string) q2spot.Row {
	t.Helper()
	for _, x := range r.Rows {
		if x.Title == title {
			return x
		}
	}
	t.Fatalf("no row %q in\n%s", title, lines(r))
	return q2spot.Row{}
}

// Everything is on the first page, in the order it's used, and nothing is a Settings submenu.
func TestMenuIsFlat(t *testing.T) {
	now := time.Unix(10000, 0)
	v := app.View{Mode: app.Away, Config: cfg(t), MTU: 1280, Here: homenet.Here{Network: home},
		Tunnel: tunnel.Status{Up: true, LastHandshake: now.Add(-12 * time.Second)}, Claimed: []netip.Addr{nas}}
	r := newRig(t, v, allCaps, settings.Settings{Hosts: []netip.Addr{nas}, Ports: []uint16{8123, 5000}, Homes: []homenet.Network{home}})
	m := r.h("menu", nil)
	want := []string{"Home Tunnel", "Connected", "Check Connection", "Home Servers", "Home Names", "Extra Ports:", "Home Wi-Fi",
		"Start with Wi-Fi", "Keep Wi-Fi On", "Packet Size", "Tunnel Config", "About"}
	if m.Message != "refresh" || !reflect.DeepEqual(titles(m), want) {
		t.Fatalf("message %q, rows\n%s", m.Message, lines(m))
	}
	for title, sub := range map[string]string{
		"Connected":     "Last handshake 12 s ago",
		"Home Servers":  "192.168.1.20",
		"Home Names":    "Off",
		"Extra Ports:":  "8123, 5000",
		"Home Wi-Fi":    "Home · on it now",
		"Packet Size":   "Automatic · 1280",
		"Tunnel Config": "home.example.org:51820",
		"About":         "q2-v0.1",
	} {
		if got := row(t, m, title).Subtitle; got != sub {
			t.Errorf("%s: %q, want %q", title, got, sub)
		}
	}
	if p := row(t, m, "Extra Ports:"); p.Kind != "field" || p.Position != "8123,5000" {
		t.Fatalf("ports %+v", p)
	}
	for _, x := range m.Rows {
		if x.URI == "settings" {
			t.Fatal("a Settings submenu")
		}
	}
	if r := r.h("settings", nil); r.Status != "unsupported" {
		t.Fatalf("settings: %+v", r)
	}
}

func TestMenuNotSetUp(t *testing.T) {
	r := newRig(t, app.View{Mode: app.NotSetUp}, "switch", settings.Settings{})
	m := r.h("menu", nil)
	if got := lines(m); !strings.Contains(got, "Not set up|Copy your tunnel's .conf file to the card, then Set Up below") ||
		!strings.Contains(got, "Set Up|") || !strings.Contains(got, "Home Servers|Add your server's address") ||
		!strings.Contains(got, "Extra Ports:|None") || !strings.Contains(got, "Home Wi-Fi|Not set: choose it at home") ||
		!strings.Contains(got, "Tunnel Config|Not set up") || strings.Contains(got, "Keep Wi-Fi On") {
		t.Fatalf("%s", got)
	}
	if p := row(t, m, "Extra Ports:"); p.Position != "" {
		t.Fatalf("no fieldtext, yet a starting text: %+v", p)
	}
}

// Until both are done, the status row says what to do next.
func TestStatusNextSteps(t *testing.T) {
	now := time.Unix(10000, 0)
	fresh := tunnel.Status{Up: true, LastHandshake: now.Add(-3 * time.Second)}
	for _, tc := range []struct {
		v    app.View
		s    settings.Settings
		want string
	}{
		{app.View{Mode: app.Away, Config: cfg(t), Tunnel: fresh}, settings.Settings{}, "Almost set up|Next: add your home server's address under Home Servers"},
		{app.View{Mode: app.Away, Config: cfg(t), Tunnel: fresh}, settings.Settings{Hosts: []netip.Addr{nas}}, "Connected|Next: at home, choose Home Wi-Fi below"},
		{app.View{Mode: app.Away, Config: cfg(t), Tunnel: fresh}, settings.Settings{Hosts: []netip.Addr{nas}, Homes: []homenet.Network{home}}, "Connected|Last handshake 3 s ago"},
		{app.View{Mode: app.Away, Config: cfg(t), Tunnel: tunnel.Status{Up: true}}, settings.Settings{Hosts: []netip.Addr{nas}, Homes: []homenet.Network{home}}, "Connecting…|"},
		{app.View{Mode: app.Away, Config: cfg(t), Tunnel: tunnel.Status{Up: true, Tx: 900}}, settings.Settings{Hosts: []netip.Addr{nas}}, "No answer from home|"},
		{app.View{Mode: app.Away, Config: cfg(t), Tunnel: tunnel.Status{Up: true, ResolveErr: "can't look up home.example.org"}}, settings.Settings{Hosts: []netip.Addr{nas}}, "Can't find your home server|can't look up home.example.org"},
		{app.View{Mode: app.Home, Config: cfg(t)}, settings.Settings{Hosts: []netip.Addr{nas}, Homes: []homenet.Network{home}}, "At home|"},
		{app.View{Mode: app.Off, Config: cfg(t)}, settings.Settings{}, "Off|"},
		{app.View{Mode: app.Away, Config: cfg(t), Where: store.Card}, settings.Settings{Hosts: []netip.Addr{nas}}, "Warning: config kept on the SD card|"},
		{app.View{Mode: app.Away, Config: cfg(t), Problems: []string{"listen 192.168.1.20:80: in use"}}, settings.Settings{Hosts: []netip.Addr{nas}}, "Problem|listen 192.168.1.20:80: in use"},
	} {
		r := newRig(t, tc.v, allCaps, tc.s)
		if got := lines(r.h("menu", nil)); !strings.Contains(got, tc.want) {
			t.Errorf("want %q in\n%s", tc.want, got)
		}
	}
}

// Check Connection opens a list: how they were tried, then every address and port, answers first.
func TestCheckPage(t *testing.T) {
	r := newRig(t, app.View{Mode: app.Away, Config: cfg(t)}, allCaps, settings.Settings{})
	ap := netip.MustParseAddrPort
	r.app.probes = []app.Probe{{AddrPort: ap("192.168.1.20:80"), OK: true}, {AddrPort: ap("192.168.1.20:443")},
		{AddrPort: ap("192.168.1.20:5000"), OK: true}, {AddrPort: ap("192.168.1.20:8123"), OK: true}}
	r.app.checkMsg = "Through the tunnel"
	got := lines(r.h("check", nil))
	want := "Through the tunnel|3 of 4 answer\n192.168.1.20:80|Answers\n192.168.1.20:5000|Answers\n" +
		"192.168.1.20:8123|Answers\n192.168.1.20:443|No answer"
	if got != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
	r.app.probes, r.app.checkMsg = nil, "Set up the tunnel first"
	if got := lines(r.h("check", nil)); got != "Set up the tunnel first|" {
		t.Fatalf("%s", got)
	}
}

func TestHostsPage(t *testing.T) {
	c, err := conf.Parse(strings.Replace(cfgText, "AllowedIPs = 0.0.0.0/0", "AllowedIPs = 10.8.0.1/32, 192.168.1.0/24", 1))
	if err != nil {
		t.Fatal(err)
	}
	gw := netip.MustParseAddr("192.168.1.1")
	v := app.View{Mode: app.Away, Config: c, Claimed: []netip.Addr{netip.MustParseAddr("10.8.0.1"), nas},
		Skipped: []app.Skip{{Addr: gw, Why: "This Wi-Fi's router has the same address"}}}
	r := newRig(t, v, allCaps, settings.Settings{Hosts: []netip.Addr{nas, gw}, Ports: []uint16{8123}})
	p := r.h("hosts", nil)
	want := "10.8.0.1|Through the tunnel here · from your tunnel config\n" +
		"192.168.1.20|Through the tunnel here\n" +
		"192.168.1.1|This Wi-Fi's router has the same address\n" +
		"Add Address:|As your apps use it at home, such as 192.168.1.50\n" +
		"Ports Carried|80, 443, 4533, 8096, 8123, 8920, 32400\n" +
		"To remove an address|Hold Play/Pause on it"
	if got := lines(p); got != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
	if own := p.Rows[0]; own.Kind != "info" || own.Position != "" {
		t.Fatalf("the config's own can be removed: %+v", own)
	}
	if added := p.Rows[1]; added.Kind != "info" || added.Position != "hostopts" || added.Context != "192.168.1.20" {
		t.Fatalf("added %+v: Centre must not delete, Play/Pause held must offer Remove", added)
	}
	if m := r.h("menu", nil); row(t, m, "Home Servers").Subtitle != "10.8.0.1 and 2 more · 1 not through the tunnel here" {
		t.Fatalf("%q", row(t, m, "Home Servers").Subtitle)
	}
}

// Play/Pause held on a server offers Q2 Pod's hold menu, whose Remove removes it at once; firmware
// without the menu takes a second hold instead.
func TestHoldToRemove(t *testing.T) {
	r := newRig(t, app.View{Mode: app.Away, Config: cfg(t)}, allCaps, settings.Settings{Hosts: []netip.Addr{nas}, Homes: []homenet.Network{home, cafe}})
	m := r.h("hostopts", []string{"192.168.1.20"})
	if m.Message != "options" || len(m.Rows) != 1 || m.Rows[0] != (q2spot.Row{Kind: "action", URI: "rmhost", Title: "Remove", Context: "192.168.1.20"}) {
		t.Fatalf("%+v", m)
	}
	if len(r.app.removed) != 0 {
		t.Fatal("removed before Remove was picked")
	}
	if got := r.h("rmhost", []string{"192.168.1.20"}); got.Message != "Removed 192.168.1.20" || len(r.app.removed) != 1 {
		t.Fatalf("%+v", got)
	}
	if m := r.h("homeopts", []string{"1"}); m.Message != "options" || m.Rows[0].URI != "rmhome" || m.Rows[0].Title != "Forget" || m.Rows[0].Context != "1" {
		t.Fatalf("%+v", m)
	}
	r.h("rmhome", []string{"1"})
	if !reflect.DeepEqual(r.app.forgot, []int{1}) {
		t.Fatalf("forgot %v", r.app.forgot)
	}

	old := newRig(t, app.View{Mode: app.Away, Config: cfg(t)}, "switch", settings.Settings{Hosts: []netip.Addr{nas}})
	if m := old.h("hostopts", []string{"192.168.1.20"}); m.Message != "Hold again to remove 192.168.1.20" || len(old.app.removed) != 0 {
		t.Fatalf("%+v", m)
	}
	*old.now = old.now.Add(11 * time.Second)
	if old.h("hostopts", []string{"192.168.1.20"}); len(old.app.removed) != 0 {
		t.Fatal("a hold 11 s later removed it")
	}
	if m := old.h("hostopts", []string{"192.168.1.20"}); m.Message != "Removed 192.168.1.20" || len(old.app.removed) != 1 {
		t.Fatalf("%+v", m)
	}
}

func TestHomesPage(t *testing.T) {
	r := newRig(t, app.View{Here: homenet.Here{Network: cafe}}, allCaps, settings.Settings{Homes: []homenet.Network{home}})
	p := r.h("homes", nil)
	want := "This Wi-Fi|Cafe\nThis Is My Home Wi-Fi|Press it only at home\nHome|Router aa:bb:cc:dd:ee:ff\nTo forget one|Hold Play/Pause on it"
	if got := lines(p); got != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
	if h := p.Rows[2]; h.Kind != "info" || h.Position != "homeopts" || h.Context != "0" {
		t.Fatalf("%+v", h)
	}
	r = newRig(t, app.View{Here: homenet.Here{Network: home}}, allCaps, settings.Settings{Homes: []homenet.Network{cafe, home}})
	got := lines(r.h("homes", nil))
	if !strings.Contains(got, "This is a home Wi-Fi|") || !strings.Contains(got, "Home|Router aa:bb:cc:dd:ee:ff · on it now") {
		t.Fatalf("%s", got)
	}
	if sub := row(t, r.h("menu", nil), "Home Wi-Fi").Subtitle; sub != "Home · on it now" {
		t.Fatalf("%q", sub)
	}
}

func TestSetupListsCardConfs(t *testing.T) {
	r := newRig(t, app.View{Mode: app.NotSetUp}, allCaps, settings.Settings{})
	if got := lines(r.h("setup", nil)); !strings.HasPrefix(got, "No .conf file on the card|") {
		t.Fatalf("%s", got)
	}
	os.WriteFile(filepath.Join(filepath.Dir(r.dir), "Q2.conf"), []byte(cfgText), 0o644)
	s := r.h("setup", nil)
	if len(s.Rows) != 1 || s.Rows[0].URI != "import" || s.Rows[0].Context != "Q2.conf" {
		t.Fatalf("%+v", s.Rows)
	}
	if got := r.h("import", []string{"Q2.conf"}); got.Message != "Set up: Q2.conf deleted from the card" {
		t.Fatalf("%+v", got)
	}
}

// Q2 Pod (2.0.6 on) can move the app's folder into .q2/apps: Set Up still lists the card's top folder,
// and About names the folder the licences are in.
func TestAMovedFolder(t *testing.T) {
	for _, rel := range []string{".tunnel", ".q2/apps/tunnel"} {
		root := t.TempDir()
		dir := filepath.Join(root, filepath.FromSlash(rel))
		os.MkdirAll(dir, 0o755)
		os.WriteFile(filepath.Join(root, "Q2.conf"), []byte(cfgText), 0o644)
		h := Handler(Deps{App: &fakeApp{view: app.View{Mode: app.NotSetUp}}, Dir: dir, Stop: func() {},
			Caps: func() string { return allCaps }, Now: time.Now, Version: "q2-v0.1"})
		if s := h("setup", nil); len(s.Rows) != 1 || s.Rows[0].URI != "import" || s.Rows[0].Context != "Q2.conf" {
			t.Errorf("%s: set up %+v", rel, s.Rows)
		}
		if got := lines(h("about", nil)); !strings.Contains(got, "Licences|"+rel+"/LICENSES.txt") {
			t.Errorf("%s: about %s", rel, got)
		}
	}
}

// Neither internal storage nor Vault taking the config, Set Up says why and asks: only a second press
// within 10 s keeps it on the card unencrypted.
func TestSetupAsksBeforePlainText(t *testing.T) {
	r := newRig(t, app.View{Mode: app.NotSetUp}, allCaps, settings.Settings{})
	r.app.plain = "Vault isn't installed"
	got := r.h("import", []string{"Q2.conf"})
	if got.Message != "The Q2's internal storage can't take it, and Vault isn't installed. Press again to keep it on the card unencrypted, where anyone with the card can use your tunnel" || len(r.app.onCard) != 0 {
		t.Fatalf("%+v kept %v", got, r.app.onCard)
	}
	*r.now = r.now.Add(11 * time.Second)
	if r.h("import", []string{"Q2.conf"}); len(r.app.onCard) != 0 {
		t.Fatal("a press 11 s later kept it")
	}
	if got := r.h("import", []string{"Q2.conf"}); got.Message != "Set up: Q2.conf deleted from the card" || len(r.app.onCard) != 1 {
		t.Fatalf("%+v kept %v", got, r.app.onCard)
	}
}

// Where the config is kept, and the wait for Vault, as the pages say them.
func TestVaultWording(t *testing.T) {
	for where, want := range map[store.Where]string{store.Card: "Kept In|The SD card, unencrypted", store.Vault: "Kept In|Sealed by Vault on the SD card"} {
		r := newRig(t, app.View{Config: cfg(t), Where: where}, allCaps, settings.Settings{})
		if got := lines(r.h("config", nil)); !strings.Contains(got, want) {
			t.Errorf("want %q in\n%s", want, got)
		}
	}
	r := newRig(t, app.View{Mode: app.NotSetUp, Where: store.Vault, ConfigErr: store.ErrWaiting.Error()}, allCaps, settings.Settings{})
	if got := lines(r.h("menu", nil)); !strings.Contains(got, "Waiting for Vault|Your config is sealed in Vault") || strings.Contains(got, "Warning") {
		t.Fatalf("%s", got)
	}
}

func TestPacketSize(t *testing.T) {
	r := newRig(t, app.View{Config: cfg(t), MTU: 1280}, allCaps, settings.Settings{})
	p := r.h("mtu", nil)
	if p.Rows[0].Title != "✓ Automatic" || p.Rows[0].Subtitle != "1280: fits mobile data and phone hotspots" || p.Rows[0].Context != "0" {
		t.Fatalf("%+v", p.Rows[0])
	}
	if got := r.h("setmtu", []string{"1200"}); got.Message != "Packet size: 1200" || r.app.mtu == nil || *r.app.mtu != 1200 {
		t.Fatalf("%+v", got)
	}
	settings.Save(r.dir, settings.Settings{MTU: 1200})
	if sub := row(t, r.h("menu", nil), "Packet Size").Subtitle; sub != "1200" {
		t.Fatalf("%q", sub)
	}
	if p := r.h("mtu", nil); p.Rows[0].Title != "Automatic" || p.Rows[4].Title != "✓ 1200" {
		t.Fatalf("%s", lines(p))
	}
}

func TestConfigPage(t *testing.T) {
	r := newRig(t, app.View{Config: cfg(t), Where: store.Internal}, allCaps, settings.Settings{})
	p := r.h("config", nil)
	got := lines(p)
	for _, want := range []string{"Home Server|home.example.org:51820", "This Q2 in the Tunnel|10.8.0.2/24",
		"Carried|0.0.0.0/0", "Preshared Key|No: your server can add one for each client", "Kept In|The Q2's internal storage", "Keepalive|Every 25 s, as your config has it", "Replace Config|", "Forget Config|Press twice"} {
		if !strings.Contains(got, want) {
			t.Errorf("want %q in\n%s", want, got)
		}
	}
	if strings.Contains(got, "yAnz5") {
		t.Fatal("the private key is on the page")
	}
	if r.h("forget", nil); r.app.config {
		t.Fatal("forgot at the first press")
	}
	if r.h("forget", nil); !r.app.config {
		t.Fatal("never forgot")
	}
	if got := r.h("autostart", nil); got.Message != "Starts when you open it" || settings.AutoStart(r.dir) {
		t.Fatalf("%+v", got)
	}
}

func TestUnknownOp(t *testing.T) {
	r := newRig(t, app.View{}, allCaps, settings.Settings{})
	if got := r.h("nonsense", nil); got.Status != "unsupported" {
		t.Fatalf("%+v", got)
	}
}

// Off says what it does where the Q2 is: blocked away from home, direct at home.
func TestOffWording(t *testing.T) {
	away := newRig(t, app.View{Mode: app.Off, Config: cfg(t)}, allCaps, settings.Settings{Hosts: []netip.Addr{nas}})
	if got := lines(away.h("menu", nil)); !strings.Contains(got, "Off|Your home servers are blocked on this Wi-Fi") {
		t.Fatalf("%s", got)
	}
	home := newRig(t, app.View{Mode: app.Off, AtHome: true, Config: cfg(t)}, allCaps, settings.Settings{Hosts: []netip.Addr{nas}})
	if got := lines(home.h("menu", nil)); !strings.Contains(got, "Off|At home, apps reach your home servers directly") {
		t.Fatalf("%s", got)
	}
}

// Home Names: the switch, what they do, the home DNS server found (or typed), and the names it placed at
// home, each forgotten from Play/Pause's hold menu.
func TestHomeNamesPage(t *testing.T) {
	v := app.View{Mode: app.Away, Config: cfg(t),
		Known: []app.KnownName{{Name: "music.home.example.com", Addrs: []netip.Addr{nas}}, {Name: "nas.lan", Addrs: []netip.Addr{nas}}},
		Names: app.Names{On: true, State: app.NamesOn, DNS: netip.MustParseAddrPort("192.168.1.2:53"), How: app.HowWifi, Active: true}}
	r := newRig(t, v, allCaps, settings.Settings{})
	if sub := row(t, r.h("menu", nil), "Home Names").Subtitle; sub != "Via 192.168.1.2" {
		t.Fatalf("%q", sub)
	}
	p := r.h("names", nil)
	want := "Home Names|on\n" +
		"On|Each name is asked of your home DNS server first, through the tunnel; names it doesn't place at home go to the Wi-Fi's\n" +
		"DNS Server:|Automatic · 192.168.1.2, found on your home Wi-Fi\n" +
		"music.home.example.com|192.168.1.20 · at home\n" +
		"nas.lan|192.168.1.20 · at home\n" +
		"To forget a name|Hold Play/Pause on it\n" +
		"Other names|Go to the Wi-Fi's DNS, as before"
	if got := lines(p); got != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
	if d := p.Rows[2]; d.Kind != "field" || d.Position != "" {
		t.Fatalf("automatic: %+v", d)
	}
	if k := p.Rows[4]; k.Kind != "info" || k.Position != "nameopts" || k.Context != "nas.lan" {
		t.Fatalf("a name %+v: Centre must not forget, Play/Pause held must offer Forget", k)
	}
	if m := r.h("nameopts", []string{"nas.lan"}); m.Message != "options" || m.Rows[0] != (q2spot.Row{Kind: "action", URI: "rmname", Title: "Forget", Context: "nas.lan"}) {
		t.Fatalf("%+v", m)
	}
	if m := r.h("rmname", []string{"nas.lan"}); m.Message != "Forgot nas.lan" || !reflect.DeepEqual(r.app.forgot2, []string{"nas.lan"}) {
		t.Fatalf("%+v", m)
	}
	r.h("setdns", []string{"192.168.1.10:5335"})
	r.h("namesswitch", nil)
	if *r.app.dns != "192.168.1.10:5335" || *r.app.namesOn {
		t.Fatal("not set")
	}

	typed := newRig(t, app.View{Config: cfg(t), Names: app.Names{On: true, State: app.NamesOn, DNS: netip.MustParseAddrPort("192.168.1.10:5335"), How: app.HowSet}},
		allCaps, settings.Settings{HomeDNS: netip.MustParseAddrPort("192.168.1.10:5335")})
	if d := typed.h("names", nil).Rows[2]; d.Subtitle != "192.168.1.10:5335 · typed here; empty for automatic" || d.Position != "192.168.1.10:5335" {
		t.Fatalf("typed: %+v", d)
	}
	for _, c := range []struct {
		names app.Names
		known []app.KnownName
		label string
		state string
	}{
		{app.Names{}, nil, "Off", "Off|Names go to the Wi-Fi's DNS, as without the app"},
		{app.Names{On: true, State: app.NamesLooking}, nil, "Looking for your home DNS server…", "Looking for your home DNS server…|Asking your tunnel config's, your home Wi-Fi's and your home servers"},
		{app.Names{On: true, State: app.NamesNone, Tried: 3}, nil, "No home DNS server found", "No home DNS server found|None of 3 places answered: add the device that runs it under Home Servers, or type it below"},
		{app.Names{On: true, State: app.NamesNone}, nil, "No home DNS server found", "No home DNS server found|Nothing to ask yet: save your home Wi-Fi at home, add the device that runs it under Home Servers, or type it below"},
		{app.Names{On: true, State: app.NamesPaused}, []app.KnownName{{Name: "nas.lan", Addrs: []netip.Addr{nas}}}, "Paused while Home Tunnel is off", "Paused|Home Tunnel is off: the names below aren't asked of this Wi-Fi"},
		{app.Names{On: true, State: app.NamesWifi, DNS: netip.MustParseAddrPort("192.168.1.1:53")}, nil, "At home: through your Wi-Fi's DNS", "On|At home your Wi-Fi's DNS is your home DNS server: names go straight to it"},
		{app.Names{On: true, State: app.NamesOn, DNS: netip.MustParseAddrPort("192.168.1.2:53"), Problem: "No answer from your home DNS server, 192.168.1.2"}, nil, "No answer from 192.168.1.2", "No answer|No answer from your home DNS server, 192.168.1.2"},
		{app.Names{On: true, State: app.NamesFailed, Problem: "Port 53 is taken, by another app's name server: home names are off"}, nil, "Off: Port 53 is taken, by another app's name server: home names are off", "Can't start|Port 53 is taken, by another app's name server: home names are off"},
	} {
		r := newRig(t, app.View{Config: cfg(t), Names: c.names, Known: c.known}, allCaps, settings.Settings{})
		if got := row(t, r.h("menu", nil), "Home Names").Subtitle; got != c.label {
			t.Errorf("label %q, want %q", got, c.label)
		}
		if got := r.h("names", nil).Rows[1]; got.Title+"|"+got.Subtitle != c.state {
			t.Errorf("state %q, want %q", got.Title+"|"+got.Subtitle, c.state)
		}
	}
	taken := newRig(t, app.View{Config: cfg(t), Names: app.Names{On: true, State: app.NamesFailed,
		Problem: "Port 53 is taken, by another app's name server: home names are off"}}, allCaps, settings.Settings{})
	if got := lines(taken.h("menu", nil)); !strings.Contains(got, "Problem|Port 53 is taken") {
		t.Fatalf("%s", got)
	}
}

func TestKeepalivePage(t *testing.T) {
	r := newRig(t, app.View{Config: cfg(t)}, allCaps, settings.Settings{})
	p := r.h("keepalive", nil)
	if p.Rows[0].Title != "✓ From Config" || !strings.HasPrefix(p.Rows[0].Subtitle, "Every 25 s") || p.Rows[1].Title != "Off" || p.Rows[1].Context != "off" {
		t.Fatalf("%s", lines(p))
	}
	if got := r.h("setkeepalive", []string{"off"}); got.Message != "Keepalive off" || *r.app.keep != "off" {
		t.Fatalf("%+v", got)
	}
	settings.Save(r.dir, settings.Settings{Keepalive: "off"})
	if p := r.h("keepalive", nil); p.Rows[1].Title != "✓ Off" {
		t.Fatalf("%s", lines(p))
	}
	if sub := row(t, r.h("config", nil), "Keepalive").Subtitle; sub != "Off" {
		t.Fatalf("%q", sub)
	}
}
