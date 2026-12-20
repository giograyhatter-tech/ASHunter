#!/usr/bin/env bash
# ASHunter installer.
#
#   curl -fsSL https://raw.githubusercontent.com/giograyhatter-tech/ASHunter/main/install.sh | sudo bash
#
# Options (environment variables):
#   ASHUNTER_VERSION=v1.3.0   install a specific release (default: latest)
#   ASHUNTER_FROM_SOURCE=1    build from source with Go instead of downloading a binary
#   ASHUNTER_BINARY=/path     install a binary you already have (offline, or built elsewhere)
#
# Behind Tor/proxychains: curl honours ALL_PROXY, e.g.
#   curl -fsSL --socks5-hostname 127.0.0.1:9050 <url> | sudo ALL_PROXY=socks5h://127.0.0.1:9050 bash
set -euo pipefail

REPO="giograyhatter-tech/ASHunter"
VERSION="${ASHUNTER_VERSION:-latest}"
BIN=/usr/local/bin/ashunter
UNIT=/etc/systemd/system/ashunter.service
DATA=/usr/share/ASHunter
STATE=/var/lib/ashunter

info() { printf '\033[1;34m[*]\033[0m %s\n' "$*"; }
ok()   { printf '\033[1;32m[+]\033[0m %s\n' "$*"; }
die()  { printf '\033[1;31m[-]\033[0m %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "run as root (sudo)"
[ "$(uname -s)" = "Linux" ] || die "ASHunter runs on Linux"

case "$(uname -m)" in
  x86_64|amd64)   ARCH=amd64 ;;
  aarch64|arm64)  ARCH=arm64 ;;
  i386|i686)      ARCH=386 ;;
  armv7l|armv6l)  ARCH=arm ;;
  *) die "unsupported architecture $(uname -m)" ;;
esac

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

fetch() { curl -fsSL --retry 3 -o "$2" "$1"; }

install_binary() {
  local name="ashunter_linux_${ARCH}"
  local base="https://github.com/${REPO}/releases/latest/download"
  [ "$VERSION" = "latest" ] || base="https://github.com/${REPO}/releases/download/${VERSION}"
  info "downloading ${name} (${VERSION})"
  fetch "${base}/${name}.tar.gz" "$TMP/${name}.tar.gz" || return 1
  fetch "${base}/checksums.txt" "$TMP/checksums.txt" || return 1
  (cd "$TMP" && grep " ${name}.tar.gz\$" checksums.txt | sha256sum -c --quiet -) || die "checksum mismatch"
  tar -C "$TMP" -xzf "$TMP/${name}.tar.gz"
  install -m 0755 "$TMP/${name}/ashunter" "$BIN"
}

install_source() {
  command -v go >/dev/null 2>&1 || { info "installing Go"; apt-get update -qq && apt-get install -y -qq golang-go git; }
  local ref="main"
  [ "$VERSION" = "latest" ] || ref="$VERSION"
  info "building from source (${ref})"
  # Own Go caches in the temp dir: works without HOME (agents, cron, CI) and
  # leaves nothing behind in root's home. -modcacherw lets the trap remove it.
  export GOPATH="$TMP/gopath" GOCACHE="$TMP/gocache" GOFLAGS=-modcacherw
  # proxy.golang.org answers 403 to Tor exit nodes: fall back to each
  # module's own repository (checked against go.sum either way).
  export GOPROXY="${GOPROXY:-https://proxy.golang.org|direct}"
  fetch "https://github.com/${REPO}/archive/${ref}.tar.gz" "$TMP/src.tar.gz"
  tar -C "$TMP" -xzf "$TMP/src.tar.gz"
  local dir
  dir="$(find "$TMP" -maxdepth 1 -type d -name 'ASHunter-*' | head -n1)"
  (cd "$dir" && go mod tidy && CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o "$BIN" ./cmd/ashunter)
}

if [ -n "${ASHUNTER_BINARY:-}" ]; then
  [ -x "$ASHUNTER_BINARY" ] || die "$ASHUNTER_BINARY is not an executable file"
  install -m 0755 "$ASHUNTER_BINARY" "$BIN"
elif [ "${ASHUNTER_FROM_SOURCE:-0}" = "1" ]; then
  install_source
else
  install_binary || { info "no release binary available, building from source"; install_source; }
fi
ok "installed $("$BIN" version)"
# sudo may use a secure_path without /usr/local/bin (Kali, Debian): a link in
# /usr/bin makes 'sudo ashunter' work everywhere. A real file there is left alone.
if [ ! -e /usr/bin/ashunter ] || [ -L /usr/bin/ashunter ]; then
  ln -sfn "$BIN" /usr/bin/ashunter
fi

install -d -m 0755 "$DATA"
install -d -m 0750 "$STATE"

if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  cat > "$UNIT" <<'EOF'
[Unit]
Description=ASHunter - AS infrastructure hunter
Documentation=https://github.com/giograyhatter-tech/ASHunter
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/ashunter daemon
Restart=always
RestartSec=5
TimeoutStopSec=30
RuntimeDirectory=ashunter
RuntimeDirectoryMode=0750
StateDirectory=ashunter
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable --now ashunter >/dev/null 2>&1
  systemctl restart ashunter
  ok "service ashunter enabled and running"
else
  info "systemd not found: the console starts the service on demand"
fi

cat <<EOF

  Results:  ${DATA}/AS<number>/...
  Database: ${STATE}/ashunter.db

  Start the console:   sudo ashunter
  First steps:         as add AS64500 "My AS"   ->   prefix list   ->   scan
EOF
