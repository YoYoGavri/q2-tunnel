# Home Tunnel

A card app for the Shanling Q2 running [Q2 Pod](https://github.com/DiamondBond/q2-pod). Your Q2's other
apps reach your home servers from any Wi-Fi, through an encrypted tunnel to the tunnel server you already
run at home, such as wg-easy, PiVPN or your router's own.

Set an app up at home as usual: a music app, say, would use your server at `http://192.168.1.50:4533`
or `https://music.home.example.com`. Away from home the app keeps that same address, and Home Tunnel
carries its connections home. On your home Wi-Fi it stands aside and the app connects directly.

## What it does

- **One config file.** It uses the `.conf` file your tunnel server makes for each device, with an
  `[Interface]` and a `[Peer]` section. Copy it to the card and pick it on the Q2.
- **Home or away, by itself.** On a Wi-Fi you saved as home (its name, its router and its security), the
  tunnel is off and apps go straight to your servers. On any other Wi-Fi it starts when Wi-Fi connects.
- **Your apps keep their home addresses.** Away from home, each home server's address answers on the Q2
  itself, on the usual ports: web (80, 443, where most web apps and reverse proxies answer), Navidrome (4533),
  Jellyfin (8096, 8920), Plex (32400), and any you add. Each connection goes through the tunnel unchanged,
  so HTTPS stays end to end.
- **Safe on someone else's Wi-Fi.** Away from home, your servers' addresses stay pointed at the tunnel
  even while it can't connect, while it's turned off, and after the app stops. An app then shows that it
  can't reach your server. It never sends its login to whichever device has that address on a café's
  network.
- **Home names, with nothing to set up.** If your home has its own DNS server (your router, Pi-hole,
  AdGuard Home, Unbound, or any other), Home Tunnel finds it: the one in your tunnel config, the one your
  home Wi-Fi hands out, or one of your home servers that answers DNS. Each name the Q2 looks up is asked
  of it first, directly at home and through the tunnel away. A name it answers with an address on your
  home network (a router's `nas.lan`, a local record such as `music.home.example.com`, or a public name
  that points home) then works on the Q2 at home and away, its address carried through the tunnel by
  itself. Other names are looked up through the Wi-Fi's DNS, as before. Without a home DNS server, Home Names stays out of
  the way; **Home Names → DNS Server** takes one by hand if it isn't found.
- **Check Connection** tries each server on each port and lists which answer.
- **Status bar icon** while away: lit when the tunnel is connected, grey while not.
- **Fits mobile networks.** Its packets are 1280 bytes at most, whatever the config's `MTU` says. The
  usual 1420 is too big for many phone hotspots once the tunnel's own headers are added: connections
  open, then stall. **Packet Size** picks another size (1420, 1380, 1340 or 1200) for a
  network that needs one.

## Set up

1. On your tunnel server, make a config for the Q2 (a new peer or client) and download its `.conf` file.
   It needs an `Endpoint` your Q2 can reach from outside your home, such as your home's address or a
   dynamic DNS name with its port forwarded.
2. Copy the file to the top folder of the Q2's card.
3. Unzip a release's `q2-tunnel-vX.Y-SHA.zip` at the card's root, or install it from **System settings →
   App Store** where it's listed. Then open **System settings → Network → Home Tunnel → Set Up** and pick
   the file. Home Tunnel keeps it in the Q2's internal storage and deletes
   it from the card. Q2 Pod 2.0.6 and later moves the app's folder from `.tunnel/` to `.q2/apps/tunnel/`,
   with your settings in it; where this page says `.tunnel/`, read whichever of the two it's in.
4. Open **Home Servers** and add your servers' addresses as your apps use them at home, such as
   `192.168.1.50`. Addresses that the config's `AllowedIPs` lists one by one are there already.
5. At home, open **Home Wi-Fi** and press **This Is My Home Wi-Fi**. Do it for each Wi-Fi at home, up
   to four (a 5 GHz one, an extender's).

Then, on another Wi-Fi, **Check Connection** should say it reached your server through the tunnel.

## Limits

- **Only your home servers go through the tunnel.** The Q2's kernel has no TUN device, so the tunnel runs
  inside the app: it carries connections to the addresses on **Home Servers**, on their ports, over TCP.
  Everything else goes out over the Wi-Fi you're on, as before.
- **Names.** Without a home DNS server, names are looked up through the Wi-Fi's DNS, as before: a name
  works if its public DNS record points at your server's home address. Otherwise use the address.
- **Where the home DNS server is looked for.** Only private addresses your tunnel carries: the config's
  `DNS` line, the DNS servers your saved home Wi-Fi hands out (noted while you're on it), and your home
  servers. Elsewhere, type it under **Home Names → DNS Server**, with its port if it isn't 53.
- **What counts as your home network.** A name is a home name when your home DNS server answers it with
  an address in a private range your tunnel config names, or in the same /24 as one of your home servers
  or your home DNS server: not any private address, so a public name that points at one can't send the
  Q2's requests somewhere on your home network. A home server on another range: add one of its addresses
  under **Home Servers**. At most 8 new names are taken in 10 minutes, and 32 are kept.
- **Your home DNS server must answer the tunnel.** Away from home it's asked from the Q2's tunnel address
  (`10.8.0.x`, say). Many setups need nothing, as the server sees the tunnel as its own network. If Home
  Names says it doesn't answer, let it answer the tunnel's addresses too: Pi-hole's **Permit all
  origins**, AdGuard Home's allowed clients, dnsmasq's `local-service`, Unbound's `access-control`, or
  your router's own setting.
- **Your router's address.** If a home server has the same address as the router of the Wi-Fi you're on
  (`192.168.1.1`, say), that one can't go through the tunnel there, and the page says so.
- **Jellyfin over plain HTTP** won't sign in away from home, tunnel or not: the Jellyfin app only uses a
  plain-HTTP server on the Wi-Fi it was set up on. Give Jellyfin an HTTPS address.
- **The first connection on a Wi-Fi just joined** can take half a minute while the network settles (a
  phone's hotspot, say). An app's connection waits up to 30 seconds for it; the status row says
  **Connected** once it's through.
- **Networks that block UDP** (some hotels, offices and countries) block the tunnel too. A phone's
  hotspot works where they don't.
- **Bandwidth.** Lossless streams need your home's upload and the Wi-Fi you're on to keep up: CD quality
  is about 1.4 Mbit/s, hi-res several times that.

## Security and access

Home Tunnel runs as **root** (`root=1`), because it changes the Q2's network setup:

- While away from home, it puts your home servers' addresses on the Q2's loopback interface (labelled
  `lo:q2tun`) and listens on them. Only programs on the Q2 can use them: connections from the network
  are refused.
- While those addresses are there, it sets `net.ipv4.conf.all.arp_ignore` to 1 and `arp_announce` to 2,
  so the Q2 doesn't answer for those addresses on the Wi-Fi you're on. It saves the old values in
  `/tmp/q2-tunnel.arp` and puts them back afterwards.
- It keeps the config, with its private key, in `/mnt/data/apps/tunnel`, which only root can read. If
  internal storage can't take it, [Q2 Vault](https://github.com/js-surya/q2-vault) seals it on the card,
  if you have Vault (q2-v0.5 or later once the folder is in `.q2/apps/`): Home Tunnel reads it back and
  compares it before anything else goes. Otherwise Set
  Up says why and asks first: only a second press keeps it unencrypted in `.tunnel/userdata` on the card,
  and the page then warns that anyone with the card can use your tunnel. A config an earlier version kept
  on the card moves to internal storage, or into Vault, as soon as one of them takes it. The `.conf` file
  you copied to the card is overwritten with zeros before it's deleted, so a recovery tool can't find the
  key in the card's free space. Delete the copy on your computer too: your tunnel server can always give
  you another.
- While **Home Names** has a home DNS server, it runs a name server on `127.0.0.1:53` and puts it first
  in `/etc/resolv.conf` (lines marked `# q2-tunnel`), taking it out again when it stops or Home Names is
  turned off. Each name is asked of your home DNS server first; one it doesn't place at home goes to the
  Wi-Fi's own name servers unchanged. What it found, the server and the names it placed at home with their
  addresses, is kept in `.tunnel/userdata/homenames.json` so the next start knows at once.
- Its page answers only Q2 Pod's player (root), its socket root's alone from the moment it's made: other
  card apps can't turn the tunnel off or change what it carries. Its log, in `/tmp`, is root's alone.
  When it stops (Q2 Pod stops it before the card goes to a computer over USB), it copies the log's last
  64 KiB to `.tunnel/userdata/last-run.log`, so a problem away from home can be read there: it names your
  home servers' addresses, hides public ones (your home's own), and never holds a key.
- Another app can leave a link in `/tmp`, and the Q2 doesn't refuse to write through one there, nor on a
  card that holds them (NTFS). So Home Tunnel never writes through a link: its files are made new and
  renamed into place, its launcher's go in `/tmp/q2-tunnel.d`, a folder only root can use, and what it
  reads back from `/tmp` (the ARP values above) must be root's alone, its values the ones a Q2 has.
- Its name server and relay take a bounded number of requests at once, and the files it reads from the
  card a bounded size, so another program can't make it take more of the Q2's memory than that.
- Releases are built with a supported Go and its current libraries, and checked with
  [govulncheck](https://go.dev/doc/security/vuln/) for known vulnerabilities.

What the tunnel protects:

- **Nobody on the Wi-Fi you're on can read or change your traffic home.** Every packet is encrypted and
  authenticated with your keys. A network in between sees encrypted UDP to your home's address and
  nothing else, and a fake server, even one a hostile network's DNS points you to, can't answer without
  your server's private key.
- **Logins your apps send in the clear stay inside the tunnel away from home**, such as a token sent over
  `http://` or `ws://`. Your home servers' addresses are taken over as Home Tunnel starts, before it has
  worked out where it is, so an app that connects in those first seconds fails instead of reaching a
  device that has that address on someone else's network. Turned off away from home, Home Tunnel keeps
  them blocked; stopped away from home with **Start with Wi-Fi** on, they stay blocked until it starts
  again.
- **Your home names stay private.** Once your home DNS server has placed a name at home, that name is
  asked of it alone. While it can't be reached (the tunnel still connecting, or Home Tunnel off), the Q2
  gets the address it gave last, which goes only through the tunnel, so a café's DNS neither sees the
  name nor gets to send an app, and its login, somewhere else.
- **Only your own Wi-Fi counts as home.** Home is the Wi-Fi's name, its router and its security; the Q2
  joins a network of that name only with its password, so a copy of it needs the password too. An open
  Wi-Fi, which anyone can copy, can't be saved as home.
- **Your home server shows nothing to the internet but the tunnel's port**, which answers no one without
  a valid key: a port scan finds nothing, and floods of fake handshakes are turned away cheaply.

What it can't protect:

- **Stopped away from home with Start with Wi-Fi off**, or before Home Tunnel is set up, apps use their
  home addresses on whatever Wi-Fi you're on, as if the app weren't there: nothing would bring it back to
  carry them, so it lets them go. HTTPS on your server, where the app supports it, protects a login
  everywhere.
- **Someone who has your Wi-Fi password** can make a network that passes for your home: its name, your
  router's MAC address and its security.
- **A lost Q2 can reach your home** until you remove its peer on your tunnel server.
- **A flood of real traffic at your home's internet connection** fills it, as it would without the
  tunnel. Only your provider can stop that.
- **An app you install on the Q2 that means harm.** On Q2 Pod today any card app can change another's
  files on the card, Home Tunnel's program among them, which runs as root; that holds for every root app,
  not Home Tunnel alone. Install only apps you trust.
- **Anyone holding the card** can read your home Wi-Fi's name, its router's address and your home names
  (in `.tunnel/userdata`), never your keys.

It undoes its changes when it stops, and a reboot clears them in any case. **Remove** in the App Store
deletes the app's folder, its settings, and the config in internal storage; Vault deletes a config it
sealed 7 days after it sees the app gone. **Tunnel Config → Forget Config** deletes the config without
removing the app, Vault's sealed copy included (as soon as Vault answers, if it isn't running). If the
Q2 is lost, remove its peer on your tunnel server.

Besides the tunnel itself, it sends only a DNS lookup for your server's name (to the Wi-Fi's DNS) and one
packet to the router of the Wi-Fi you're on, to learn its MAC address. With Home Names on, the Q2's
lookups go to your home DNS server first, so it sees every name the Q2 looks up, as it does for your
other devices at home; to find it, Home Tunnel asks each place it may be one question. On the card it
reads only its own folder and the `.conf` file you pick.

## Battery

The tunnel runs only away from home, and only while Wi-Fi is on. With **Smart Wi-Fi** on, Wi-Fi turns
off after a while without use, and the tunnel with it. **Keep Wi-Fi On** keeps it up for 30
minutes, an hour, or always. A `PersistentKeepalive` line in the config wakes the Wi-Fi at that interval;
**Tunnel Config → Keepalive → Off** stops that whatever the config says. The tunnel still works for
everything your apps start, as the Q2 starts every connection itself. Home Names asks your home DNS
server once per name: a name it doesn't place at home goes straight to the Wi-Fi's DNS for up to 10
minutes after, and while no home DNS server is found it's looked for less and less often, down to every
15 minutes.

## Build

Needs Go (the version in `go.mod`, which Go fetches by itself) and Python 3:

```sh
go test ./...
contrib/shanlingq2/build.sh   # target/shanlingq2/.tunnel and the release zip
```

The binary is static Go for 32-bit little-endian MIPS with soft float. The tunnel is wireguard-go over
its userspace network stack. `internal/tunnel`'s tests run it end to end against a second instance on
the same computer.

## Credits

- [q2-tailscale](https://github.com/js-surya/q2-tailscale) by js-surya (MIT): the relay, the page
  protocol, the loopback addresses, the launcher, and the build and packaging scripts.
- [q2-jellyfin](https://github.com/A4Link/q2-jellyfin) (MIT): telling one Wi-Fi from another.
- [Q2 Pod](https://github.com/DiamondBond/q2-pod) by DiamondBond and the Q2 Pod community.

See `NOTICE`, and `LICENSES.txt` in a release, for every licence in the binary.

## License

MIT. See `LICENSE`.
