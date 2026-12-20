#!/bin/sh
# licenses.sh OUT: the licence texts for everything in the card app's binary, shipped beside it as
# .tunnel/LICENSES.txt (MIT, BSD-3-Clause and Apache-2.0 ask for their notices or licence with a binary):
# this project's own licence and NOTICE, those of the apps code was adapted from, Go's (its standard
# library is in the binary), then every module compiled in, from the module cache. From q2-tailscale's.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
out=$1
section() { printf '\n%s\n%s\n\n' "================================================================================" "$1"; }
golicense() {
    g=$(cd "$ROOT" && go env GOROOT)
    for f in "$g/LICENSE" "$g/../LICENSE"; do [ -f "$f" ] && { cat "$f"; return; }; done
    echo "missing: Go's LICENSE (BSD-3-Clause, https://go.dev/LICENSE)" >&2; exit 1
}
{
    echo "Home Tunnel for Q2 Pod: licences of the software in this app"
    section "q2-tunnel (this app)"
    cat "$ROOT/LICENSE"; echo; cat "$ROOT/NOTICE"
    for app in q2-tailscale:js-surya q2-jellyfin:A4Link q2-subsonic:andsuor q2-vault:js-surya; do
        name=${app%%:*}
        section "$name (https://github.com/${app#*:}/$name)"
        cat "$ROOT/third_party/$name/LICENSE"
    done
    section "Go (https://go.dev): the standard library"
    golicense
    cd "$ROOT"
    CGO_ENABLED=0 GOOS=linux GOARCH=mipsle GOMIPS=softfloat \
        go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}} {{.Dir}}{{end}}{{end}}' \
        "./cmd/q2-tunnel" | sort -u | while read -r path version dir; do
        lic=$(ls "$dir" | grep -i -E '^(licen[cs]e|copying)' | head -1 || true)
        [ -n "$lic" ] || { echo "missing: a licence for $path" >&2; exit 1; }
        section "$path $version"
        cat "$dir/$lic"
        for n in $(ls "$dir" | grep -i -E '^notice' || true); do echo; cat "$dir/$n"; done
    done
} > "$out"
