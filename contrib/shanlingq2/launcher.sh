#!/bin/sh
# Installed as run in the app's folder, which Q2 Pod passes as Q2_APP_DIR: /mnt/mmc/.tunnel, or
# /mnt/mmc/.q2/apps/tunnel once Q2 Pod (2.0.6 on) has moved it there, as q2app's relocatable=1 lets it.
# Older firmware sets no Q2_APP_DIR and never moves it, so the script's own folder stands in.
# Q2 Pod runs it to start the app: from its row, and with q2app's wifi=1 when Wi-Fi connects (it stops
# it again once Wi-Fi has been gone 10 s). It must return at once:
# the loop runs in the background, its pid in /tmp/q2-tunnel, and a TERM to that pid stops it.
# From q2-tailscale's (MIT), itself adapted from q2-subsonic's (MIT): the app runs from the card, not a
# copy in /tmp, which is RAM. Q2 Pod stops it before USB storage takes the card.
# The loop restarts the app after a failure, waiting 5 s and doubling to a minute; an exit of 0 (TERM,
# the page's Stop) ends it. A failed run's stderr and exit code are kept as a note, which the app adds to
# log.txt in its folder when it starts again (its last 256 KiB kept).
# The app runs as root, and /tmp is anyone's: a link another app leaves at a name root writes would have
# root write through it, as the Q2 has no fs.protected_symlinks. So root's own files go in
# /tmp/q2-tunnel.d, a folder only root can use, and the pid file, whose name Q2 Pod reads, is made there
# and renamed into place, which replaces whatever is at that name rather than writing through it.
T=${Q2TUN_TMP:-/tmp}
pid=$T/q2-tunnel
own=$T/q2-tunnel.d
[ -f "$pid" ] && [ ! -L "$pid" ] && kill -0 "$(cat "$pid")" 2>/dev/null && exit 0
dir=${Q2_APP_DIR:-$(cd "$(dirname "$0")" && pwd)}
[ -n "$dir" ] || exit 1
# The tunnel runs below the player and the screen: when the Q2 is busy (a song downloading through it),
# they get the CPU first and stay responsive, and the tunnel takes what's left.
NICE=
command -v nice >/dev/null 2>&1 && NICE="nice -n 10"
# own is a folder, not a link, this user's, and no one else's to use; anything else there is replaced.
mine() { [ -d "$own" ] && [ ! -L "$own" ] && set -- $(ls -ldn "$own") && [ "$1" = drwx------ ] && [ "$3" = "$(id -u)" ]; }
mine || { rm -rf "$own"; mkdir -m 700 "$own" || exit 1; }
(
    child=
    # A TERM keeps a crash note for the next start. An app that hasn't ended 2 s after its TERM is
    # killed, so the loop is gone within the 3 s Q2 Pod waits (addon.c's AWAY_MS); the app undoes its
    # changes (lo, the ARP guard) on the TERM, and a KILLed one's are undone at its next start.
    trap '[ -n "$child" ] && kill -TERM $child 2>/dev/null && { (sleep 2; kill -KILL $child) 2>/dev/null & w=$!; wait $child; kill $w 2>/dev/null; }; rm -f "$pid" "$own/err" "$T/q2-tunnel.state"; exit 0' TERM INT
    delay=5
    while :; do
        $NICE "$dir/q2-tunnel" -dir "$dir" -crash "$own/crash" 2>"$own/err" &
        child=$!
        wait $child
        code=$? child=
        [ $code = 0 ] && break
        { cat "$own/err"; echo "exit $code"; } >"$own/crash"
        sleep $delay &
        wait $! # not sleep alone: a TERM interrupts a wait, but waits for a foreground sleep
        [ $delay -lt 60 ] && delay=$((delay * 2))
    done
    rm -f "$pid" "$own/err" "$T/q2-tunnel.state"
) </dev/null >/dev/null 2>&1 &
echo $! >"$own/pid" && mv -f "$own/pid" "$pid"
