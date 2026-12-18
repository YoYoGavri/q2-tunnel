package settings

import (
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"q2-tunnel/internal/homenet"
)

func TestRoundTrip(t *testing.T) {
	dir := t.TempDir()
	if s := Load(dir); !reflect.DeepEqual(s, Settings{}) {
		t.Fatalf("defaults %+v", s)
	}
	s := Settings{Hosts: []netip.Addr{netip.MustParseAddr("192.168.1.50")}, Ports: []uint16{1704},
		Homes: []homenet.Network{{SSID: "Home", Gateway: "aa:bb:cc:dd:ee:ff"}}, Off: true, WifiHold: "always", MTU: 1200}
	if err := Save(dir, s); err != nil {
		t.Fatal(err)
	}
	if got := Load(dir); !reflect.DeepEqual(got, s) {
		t.Fatalf("got %+v", got)
	}
	if !s.IsHome(homenet.Network{SSID: "Home", Gateway: "aa:bb:cc:dd:ee:ff"}) || s.IsHome(homenet.Network{SSID: "Home"}) {
		t.Fatal("IsHome")
	}
}

// A file edited by hand into nonsense is the defaults, not a crash or half a setting.
func TestBadFile(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "userdata"), 0o755)
	os.WriteFile(filepath.Join(dir, File), []byte(`{"hosts":["fd00::1","10.0.0.2"],"ports":[0,80],"wifihold":"sometimes","mtu":9000}`), 0o644)
	s := Load(dir)
	if len(s.Hosts) != 1 || s.Hosts[0] != netip.MustParseAddr("10.0.0.2") || !reflect.DeepEqual(s.Ports, []uint16{80}) || s.WifiHold != "" || s.MTU != 0 {
		t.Fatalf("%+v", s)
	}
	os.WriteFile(filepath.Join(dir, File), []byte("not json"), 0o644)
	if s := Load(dir); !reflect.DeepEqual(s, Settings{}) {
		t.Fatalf("%+v", s)
	}
}

func TestPorts(t *testing.T) {
	p, err := ParsePorts("1704, 1705 1704")
	if err != nil || !reflect.DeepEqual(p, []uint16{1704, 1705}) {
		t.Fatalf("%v %v", p, err)
	}
	if _, err := ParsePorts("80,http"); err == nil {
		t.Fatal("a word read as a port")
	}
	if p, err := ParsePorts(""); err != nil || len(p) != 0 {
		t.Fatalf("empty: %v %v", p, err)
	}
	all := Settings{Ports: []uint16{1704, 80}}.AllPorts()
	if !reflect.DeepEqual(all, []uint16{80, 443, 1704, 4533, 8096, 8920, 32400}) {
		t.Fatalf("all %v", all)
	}
}

func TestAutoStart(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "q2app"), []byte("name=Home Tunnel\r\nrow=network\r\nwifi=1\r\nroot=1\r\n"), 0o644)
	if !AutoStart(dir) {
		t.Fatal("wifi=1 not read")
	}
	if err := SetAutoStart(dir, false); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "q2app"))
	if string(b) != "name=Home Tunnel\nrow=network\nroot=1\n" || AutoStart(dir) {
		t.Fatalf("off: %q", b)
	}
	SetAutoStart(dir, true)
	if !AutoStart(dir) {
		t.Fatal("on again")
	}
}
