package homenet

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

func tables(t *testing.T, route, arp string) {
	t.Helper()
	dir := t.TempDir()
	RouteFile, ARPFile, WPADir = filepath.Join(dir, "route"), filepath.Join(dir, "arp"), filepath.Join(dir, "wpa")
	t.Cleanup(func() { RouteFile, ARPFile, WPADir = "/proc/net/route", "/proc/net/arp", "/var/run/wpa_supplicant" })
	os.WriteFile(RouteFile, []byte(route), 0o644)
	os.WriteFile(ARPFile, []byte(arp), 0o644)
}

const route = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\n" +
	"wlan0\t0001A8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\n" + // the Wi-Fi's own subnet: no gateway
	"wlan0\t00000000\t0101A8C0\t0003\t0\t0\t0\t00000000\n" // default via 192.168.1.1

const arp = "IP address       HW type     Flags       HW address            Mask     Device\n" +
	"192.168.1.1      0x1         0x2         AA:BB:CC:DD:EE:FF     *        wlan0\n" +
	"192.168.1.9      0x1         0x0         00:00:00:00:00:00     *        wlan0\n"

func TestGatewayAndMAC(t *testing.T) {
	tables(t, route, arp)
	gw := defaultGateway()
	if gw != netip.MustParseAddr("192.168.1.1") {
		t.Fatalf("gateway %v", gw)
	}
	if mac := arpMAC(gw); mac != "aa:bb:cc:dd:ee:ff" {
		t.Fatalf("mac %q", mac)
	}
	if mac := arpMAC(netip.MustParseAddr("192.168.1.9")); mac != "" {
		t.Fatalf("an incomplete entry read as %q", mac)
	}
	h := Current()
	if h.GatewayIP != gw || h.Gateway != "aa:bb:cc:dd:ee:ff" || h.SSID != "" {
		t.Fatalf("here %+v", h)
	}
}

func TestNoDefaultRoute(t *testing.T) {
	tables(t, "Iface\tDestination\tGateway \tFlags\n", "")
	if h := Current(); h.GatewayIP.IsValid() || h.Gateway != "" {
		t.Fatalf("here %+v", h)
	}
}

func TestSame(t *testing.T) {
	home := Network{SSID: "Home", Gateway: "aa:bb:cc:dd:ee:ff"}
	for _, tc := range []struct {
		now  Network
		same bool
	}{
		{Network{SSID: "Home", Gateway: "aa:bb:cc:dd:ee:ff"}, true},
		{Network{SSID: "Home", Gateway: "11:22:33:44:55:66"}, false}, // a café's Wi-Fi with the same name
		{Network{SSID: "Cafe", Gateway: "aa:bb:cc:dd:ee:ff"}, false},
		{Network{SSID: "Home"}, false}, // the gateway not read yet: not home, so the tunnel holds
	} {
		if got := home.Same(tc.now); got != tc.same {
			t.Errorf("%+v: same %v", tc.now, got)
		}
	}
	if (Network{SSID: "Home"}).Same(Network{SSID: "Home"}) {
		t.Fatal("a name alone made a home")
	}
	if !(Network{Gateway: "aa:bb:cc:dd:ee:ff"}).Same(Network{SSID: "x", Gateway: "aa:bb:cc:dd:ee:ff"}) {
		t.Fatal("a home saved without its name didn't match its gateway")
	}
}

// A home saved with its security takes it into account, and an open network is never a home: copying it
// takes no password.
func TestSameSecurity(t *testing.T) {
	home := Network{SSID: "Home", Gateway: "aa:bb:cc:dd:ee:ff", Security: "WPA2-PSK"}
	for _, tc := range []struct {
		now  Network
		same bool
	}{
		{Network{SSID: "Home", Gateway: "aa:bb:cc:dd:ee:ff", Security: "WPA2-PSK"}, true},
		{Network{SSID: "Home", Gateway: "aa:bb:cc:dd:ee:ff", Security: "NONE"}, false}, // an open copy
		{Network{SSID: "Home", Gateway: "aa:bb:cc:dd:ee:ff", Security: "SAE"}, false},
		{Network{SSID: "Home", Gateway: "aa:bb:cc:dd:ee:ff"}, false}, // security unreadable: not home
	} {
		if got := home.Same(tc.now); got != tc.same {
			t.Errorf("%+v: same %v", tc.now, got)
		}
	}
	old := Network{SSID: "Home", Gateway: "aa:bb:cc:dd:ee:ff"} // saved by q2-v0.2, without security
	if !old.Same(Network{SSID: "Home", Gateway: "aa:bb:cc:dd:ee:ff", Security: "WPA2-PSK"}) {
		t.Fatal("a home saved before security was read no longer matches")
	}
	if old.Same(Network{SSID: "Home", Gateway: "aa:bb:cc:dd:ee:ff", Security: "NONE"}) {
		t.Fatal("an open copy matched an old home")
	}
	if !(Network{Security: "NONE"}).Open() || (Network{Security: "WPA2-PSK"}).Open() || (Network{}).Open() {
		t.Fatal("Open")
	}
}
