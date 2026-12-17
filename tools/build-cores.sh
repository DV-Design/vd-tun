#!/bin/bash
# Build the cores from source for the desktop packages:
#   Xray at a fixed commit, sing-box at a release; vulnerable libraries bumped to fixed versions.
#   tools/build-cores.sh   -> out/cores/<os>-<arch>/{xray,sing-box}[.exe], then govulncheck on each binary.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
OUT=$ROOT/out/cores
WORK=${TMPDIR:-/tmp}/vdtun-cores
XRAY=a4a3dff            # Xray 26.10.31
SINGBOX=v1.14.4
# fixed versions for the govulncheck findings of 2026-12-09 and 2026-12-17 (the latter: pion/dtls, x/net, chi and Go itself);
# no clash API in the client build (it pulled in go-chi with three IP-spoofing advisories)
export GOTOOLCHAIN=go1.27.5
BUMP="github.com/andybalholm/brotli@v1.2.7 golang.org/x/net@v0.64.0 github.com/klauspost/compress@v1.20.2
  google.golang.org/grpc@v1.84.0 github.com/go-chi/chi/v5@v5.5.0 golang.org/x/crypto@v0.60.0 github.com/gorilla/websocket@d67f41855da4
  github.com/pion/dtls/v3@v3.1.14"
TARGETS=${TARGETS:-"darwin/arm64 windows/amd64"}

build() { # name package version tags ldflags
  local d=$WORK/$1
  rm -rf "$d"; mkdir -p "$d"; cd "$d"
  go mod init cb >/dev/null 2>&1
  go get "$2@$3" >/dev/null
  for m in $BUMP; do
    go get "$m" >/dev/null   # an unused module only adds an inert requirement
  done
  go get "$2@$3" >/dev/null   # refresh go.sum for the bumped graph, same core version
  for m in $BUMP; do   # an older pin further down the list can pull a library back: say so instead of shipping it
    case $m in *@v*) go list -m -f '{{.Path}}@{{.Version}}' "${m%@*}" | awk -v w="$m" '{ print; if ($0 != w) print "NOTE: wanted " w }' ;; esac
  done
  for t in $TARGETS; do
    local os=${t%/*} arch=${t#*/} ext=""
    local lf=""
    [ "$os" = windows ] && ext=.exe
    [ "$os" = android ] && lf="-checklinkname=0"   # wlynxg/anet (Android interfaces) links into net internals
    mkdir -p "$OUT/$os-$arch"
    GOOS=$os GOARCH=$arch CGO_ENABLED=0 go build -trimpath -tags "$4" -ldflags "-s -w -buildid= $lf $5" \
      -o "$OUT/$os-$arch/$1$ext" "$2"
  done
}

build xray github.com/xtls/xray-core/main "$XRAY" "" ""
build sing-box github.com/sagernet/sing-box/cmd/sing-box "$SINGBOX" "with_gvisor,with_quic,with_utls" \
  "-X github.com/sagernet/sing-box/constant.Version=${SINGBOX#v}"

export PATH=$PATH:$(go env GOPATH)/bin
for f in "$OUT"/*/*; do
  echo "== $f"
  govulncheck -mode binary "$f" | grep -E "^Vulnerability #|No vulnerabilities" || true
done
