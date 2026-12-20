package main

import (
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"q2-tunnel/internal/app"
)

// removeScript outlives the app. The App Store's Remove stops the app, then deletes its card folder,
// but not the tunnel config it keeps in internal storage, with its private key: so, after a stop, this
// watches the card folder for tries×gap seconds, and once it's gone with the card still mounted (a
// Remove, not the card taken out or handed to USB storage, which take the folder with them) deletes the
// config's folder too, and the home addresses a stop away from home left blocked on lo, putting the ARP
// guard's values back. From q2-tailscale (MIT, third_party/q2-tailscale/LICENSE).
//
// The folder can also move: Q2 Pod (2.0.6 on) moves .tunnel to .q2/apps/tunnel as it updates the app,
// q2app's relocatable=1 letting it, and back for a release without that line, each a single rename. A
// move is no Remove, so the app is gone only when neither folder is there.
//
// A card pulled during the watch makes the folder look gone while /proc/mounts still lists the card
// until it's unmounted, so the card must also still be readable, and the folder still gone after.
const removeScript = `dir=$1 other=$2 card=$3 keys=$4 mounts=$5 tries=$6 gap=$7
gone() { [ ! -e "$dir" ] && [ ! -e "$other" ]; }
i=0
while [ "$i" -lt "$tries" ]; do
	if gone; then
		ls -a "$card" >/dev/null 2>&1 && grep -q " $card " "$mounts" && gone && {
			rm -rf "$keys"
			for a in $(ip -4 addr show dev lo 2>/dev/null | awk '$NF == "lo:q2tun" {print $2}'); do
				ip addr del "$a" dev lo
			done
			f=/tmp/q2-tunnel.arp
			if [ -f "$f" ] && [ ! -L "$f" ] && set -- $(ls -ln "$f") && [ "$1" = -rw------- ] && [ "$3" = "$(id -u)" ]; then
				while IFS='=' read -r k v; do
					case "$k=$v" in arp_ignore=[0-3] | arp_announce=[0-2]) echo "$v" >"/proc/sys/net/ipv4/conf/all/$k" ;; esac
				done <"$f"
			fi
			rm -f "$f"
		}
		exit 0
	fi
	sleep "$gap"
	i=$((i + 1))
done
`

// watchRemove is removeScript for the app's card folder dir and the other folder Q2 Pod can move it to
// on the same card (app.CardRoot), and the config's folder keys, the mounts read from mounts; nil when
// either path is too short to trust with rm -rf.
func watchRemove(dir, keys, mounts string, tries int, gap string) *exec.Cmd {
	deep := func(p string, n int) bool {
		return filepath.IsAbs(p) && filepath.Clean(p) == p && len(strings.Split(strings.Trim(p, "/"), "/")) >= n
	}
	if !deep(keys, 3) || !deep(dir, 2) {
		return nil
	}
	card := app.CardRoot(dir)
	other := filepath.Join(card, ".q2", "apps", "tunnel")
	if dir == other {
		other = filepath.Join(card, ".tunnel")
	}
	return exec.Command("/bin/sh", "-c", removeScript, "sh", dir, other, card, keys, mounts,
		strconv.Itoa(tries), gap)
}
