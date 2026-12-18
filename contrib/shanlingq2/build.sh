#!/bin/sh
# Home Tunnel for the Shanling Q2: static Go for 32-bit little-endian MIPS with soft float, staged with its
# card files in OUT/.tunnel and zipped as a release ships it, OUT/q2-tunnel-vX.Y-SHA.zip, to unzip at the
# card's root (or for System settings -> App Store to install). From q2-tailscale's (MIT).
#   contrib/shanlingq2/build.sh [OUT]
# Needs Go (the version go.mod names) and python3.
set -eu
APP=tunnel
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
OUT=${1:-$ROOT/target/shanlingq2}
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
VERSION=$(sed -n 's/^const version = "q2-\(v[0-9.]*\)"$/\1/p' "$ROOT/cmd/q2-$APP/main.go")
[ -n "$VERSION" ] || { echo "build.sh: no version constant in cmd/q2-$APP/main.go" >&2; exit 1; }
SHA=$(git -C "$ROOT" rev-parse --short=7 HEAD 2>/dev/null || echo local)
PY=$(command -v python3 || command -v python)

R="$OUT/.$APP"
rm -rf "$R"
mkdir -p "$R"
cd "$ROOT"
CGO_ENABLED=0 GOOS=linux GOARCH=mipsle GOMIPS=softfloat \
    go build -trimpath -ldflags='-s -w -buildid=' -o "$R/q2-$APP" "./cmd/q2-$APP"
chmod 755 "$R/q2-$APP"
sh "$HERE/licenses.sh" "$R/LICENSES.txt" # the licences of what's in the binary, shipped beside it
"$PY" -I "$HERE/icons.py" "$R"
cp "$HERE/launcher.sh" "$R/run" && chmod 755 "$R/run"
cp "$HERE/q2app" "$R/q2app" && chmod 644 "$R/q2app"
rm -f "$OUT"/q2-$APP-*.zip
"$PY" -I "$HERE/package.py" "$R" "$OUT/q2-$APP-$VERSION-$SHA.zip"
