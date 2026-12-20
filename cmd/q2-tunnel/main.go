// Command q2-tunnel reaches a home network from a Shanling Q2 running Q2 Pod, as a card app: on any Wi-Fi
// but a home one, connections the Q2's other apps make to the home servers' addresses go through an
// encrypted tunnel to the home's tunnel server. See README.md.
package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"sync"
	"syscall"
	"time"

	"q2-tunnel/internal/app"
	"q2-tunnel/internal/arpguard"
	"q2-tunnel/internal/homenet"
	"q2-tunnel/internal/loopback"
	"q2-tunnel/internal/pages"
	"q2-tunnel/internal/q2spot"
	"q2-tunnel/internal/relay"
	"q2-tunnel/internal/resolvconf"
	"q2-tunnel/internal/safefile"
	"q2-tunnel/internal/store"
	"q2-tunnel/internal/tunnel"
)

const version = "q2-v0.6"

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

// run is main without the process: the exit code it returns. 0 is a stop (TERM, INT, the page's Stop),
// which ends the launcher's loop; anything else is a failure it restarts.
func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("q2-tunnel", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", defaultDir(), "the app's card folder (.tunnel, or .q2/apps/tunnel)")
	socket := fs.String("socket", "/tmp/q2-tunnel.browse.sock", "the page's Q2SPOT/1 socket")
	statePath := fs.String("state", "/tmp/q2-tunnel.state", "Q2 Pod's status file for the app")
	keys := fs.String("keys", "/mnt/data/apps/tunnel", "the Q2's internal storage for the tunnel config")
	logPath := fs.String("log", "/tmp/q2-tunnel.log", "the log, capped at 256 KiB (one older copy kept)")
	resolv := fs.String("resolv", "/etc/resolv.conf", "the resolver configuration home names put our name server in")
	dns := fs.String("dns", "127.0.0.1:53", "where the name server for home names listens")
	crash := fs.String("crash", "", "a failed run's note, from the launcher, to add to the card's log.txt")
	showVersion := fs.Bool("version", false, "print the version and exit")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *showVersion {
		fmt.Fprintln(stdout, version)
		return 0
	}

	tuneMemory(os.Getenv, debug.SetGCPercent, debug.SetMemoryLimit)
	logf := cappedLog(*logPath, 256<<10)
	logf("%s starting in %s", version, *dir)
	if *crash != "" {
		if err := noteCrash(*crash, *dir); err != nil {
			logf("the last run's crash note: %v", err)
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	tun := &tunnel.Tunnel{Logf: logf, Resolve: wifiResolver(*resolv)}
	a := &app.App{Tun: tun, Loop: &loopback.Manager{}, Relay: &relay.Relay{Dial: tun.Dial}, ARP: &arpguard.Guard{},
		Here: homenet.Current, Quick: homenet.Quick, Store: store.Store{Keys: *keys, Card: *dir, Vault: store.VaultClient{}}, Dir: *dir,
		StatePath: *statePath, ResolvPath: *resolv, DNSAddr: *dns, Logf: logf}
	go func() {
		h := pages.Handler(pages.Deps{App: a, Dir: *dir, Stop: stop, Version: version})
		if err := q2spot.Serve(ctx, *socket, h); err != nil {
			logf("page socket: %v", err)
		}
	}()
	go func() {
		<-ctx.Done() // at the TERM itself: the launcher KILLs the app 2 s on
		startRemoveWatch(*dir, *keys, logf)
	}()
	defer func() { // after "stopped": the card keeps this run's log
		if err := keepLog(*logPath, *dir); err != nil {
			fmt.Fprintln(stderr, "keeping the log:", err)
		}
	}()
	if err := a.Run(ctx); err != nil {
		logf("%v", err)
		fmt.Fprintln(stderr, err)
		return 1
	}
	os.Remove(*socket)
	logf("stopped")
	return 0
}

// wifiResolver looks names up with the Wi-Fi's own name servers (resolv.conf's, but ours), never with
// the app's: the tunnel server's name may be one the home DNS server answers, which the app's name server
// would ask through the very tunnel the lookup is for.
func wifiResolver(resolv string) func(ctx context.Context, host string) ([]netip.Addr, error) {
	r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		b, _ := os.ReadFile(resolv)
		err := errors.New("the Wi-Fi has no name server")
		for _, up := range resolvconf.Upstreams(b) {
			var d net.Dialer
			var c net.Conn
			if c, err = d.DialContext(ctx, network, up.String()); err == nil {
				return c, nil
			}
		}
		return nil, err
	}}
	return func(ctx context.Context, host string) ([]netip.Addr, error) { return r.LookupNetIP(ctx, "ip", host) }
}

// tuneMemory keeps the heap small on the Q2 (128 MB, no swap): collected at half its live size again
// (GOGC 50) and under a 12 MiB soft limit. GOGC or GOMEMLIMIT in the environment wins. From q2-tailscale.
func tuneMemory(getenv func(string) string, setGC func(int) int, setLimit func(int64) int64) {
	if getenv("GOGC") == "" {
		setGC(50)
	}
	if getenv("GOMEMLIMIT") == "" {
		setLimit(12 << 20)
	}
}

// cappedLog writes timestamped lines to path; past max bytes the file becomes path.1 and starts over.
// It never logs keys: the config's are only ever in internal/conf and the device. It is root's alone
// (0600): it names the home server and its addresses. In /tmp, where any app can leave a link, it never
// writes through one (internal/safefile). From q2-tailscale.
func cappedLog(path string, max int64) func(string, ...any) {
	var mu sync.Mutex
	return func(format string, args ...any) {
		mu.Lock()
		defer mu.Unlock()
		if fi, err := os.Lstat(path); err == nil && fi.Size() > max {
			os.Rename(path, path+".1")
		}
		line := fmt.Sprintf("%s %s\n", time.Now().Format("2006-01-02 15:04:05"), fmt.Sprintf(format, args...))
		safefile.Append(path, []byte(line), 0o600)
	}
}

// cardLog is the launcher's log of failed runs on the card, and how much of it is kept.
const (
	cardLog     = "log.txt"
	cardLogSize = 256 << 10
)

// noteCrash adds the launcher's note of a failed run (its stderr and exit code, in its own folder in /tmp)
// to the card's log.txt, the last cardLogSize bytes kept, and deletes the note.
func noteCrash(note, dir string) error {
	b, err := safefile.ReadOwn(note, cardLogSize)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	defer os.Remove(note)
	if err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(dir, "q2app")); err != nil {
		return nil // the app's folder is going: nothing to keep
	}
	path := filepath.Join(dir, cardLog)
	old, err := safefile.Read(path, 2*cardLogSize)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		old = nil // something else there (a link, a huge file): started again
	}
	return safefile.WriteFile(path, tail(append(old, b...), cardLogSize), 0o644)
}

// tail is b's last n bytes, from the start of a line.
func tail(b []byte, n int) []byte {
	if len(b) <= n {
		return b
	}
	b = b[len(b)-n:]
	if i := bytes.IndexByte(b, '\n'); i >= 0 {
		b = b[i+1:]
	}
	return b
}

// publicAddr is an IPv4 address with an optional port, in a log line.
var publicAddr = regexp.MustCompile(`\b\d{1,3}(\.\d{1,3}){3}\b`)

// redact hides the public IPv4 addresses in a log (the home's own, the tunnel server's) from the card's
// copy, which anyone holding the card can read: home network and Wi-Fi addresses stay, to tell what
// happened.
func redact(b []byte) []byte {
	return publicAddr.ReplaceAllFunc(b, func(m []byte) []byte {
		a, err := netip.ParseAddr(string(m))
		if err != nil || a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsUnspecified() ||
			netip.MustParsePrefix("100.64.0.0/10").Contains(a) {
			return m
		}
		return []byte("(public address)")
	})
}

// keptLog is the log the card keeps, under the app's folder, and how much of it.
const (
	keptLog  = "userdata/last-run.log"
	keptSize = 64 << 10
)

// keepLog copies the log's last keptSize bytes to the card as the app stops, whole lines, so what
// happened away from home can be read on a computer: /tmp is gone at power-off, and Q2 Pod stops the app
// before it hands the card to USB storage. It writes only into the app's folder as it is (q2app there):
// an app being removed leaves nothing behind. The log never holds a key.
func keepLog(logPath, dir string) error {
	if _, err := os.Stat(filepath.Join(dir, "q2app")); err != nil {
		return nil
	}
	b, err := safefile.ReadOwn(logPath, 1<<20)
	if err != nil {
		return err
	}
	if len(b) < keptSize {
		if old, err := safefile.ReadOwn(logPath+".1", 1<<20); err == nil {
			b = append(old, b...)
		}
	}
	path := filepath.Join(dir, keptLog)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return safefile.WriteFile(path, redact(tail(b, keptSize)), 0o644)
}

// defaultDir is the folder the binary is in: the card app's own folder.
func defaultDir() string {
	exe, err := os.Executable()
	if err != nil {
		return "."
	}
	return filepath.Dir(exe)
}
