#!/usr/bin/env bash
# Installs vpnit as a systemd service on a server.
#
#   sudo scripts/install.sh [--binary target/vpnit-native]
#   scripts/install.sh --root /tmp/stage      # stage into a directory instead (no root, no user, no systemctl)
#
# Puts:  /usr/local/bin/vpnit                      the native binary
#        /etc/vpnit/                               config dir, root:vpnit 0750
#        /etc/systemd/system/vpnit@.service        tunnel unit (one instance per /etc/vpnit/<name>.conf)
#        /etc/systemd/system/vpnit-firewall.service  loads /etc/vpnit/firewall.nft (from server-setup.sh)
#        /etc/systemd/system/vpnit-web.service     the optional sign-up site (vpnit web, /etc/vpnit/web.conf)
#        /etc/systemd/system/caddy.service         HTTPS in front of it (if you install /usr/local/bin/caddy)
# and creates the system user "vpnit". It does not start anything.
set -euo pipefail

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="$SRC/target/vpnit-native"
ROOT=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --binary) BIN=$2; shift 2 ;;
    --root) ROOT=$2; shift 2 ;;
    -h|--help) sed -n '2,15p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done

[[ -x "$BIN" ]] || { echo "no executable at $BIN (build it: mvn -Pnative package, or pass --binary)" >&2; exit 1; }
"$BIN" selftest >/dev/null || { echo "$BIN selftest failed; refusing to install" >&2; exit 1; }
if [[ -z "$ROOT" && $EUID != 0 ]]; then echo "run as root (or stage with --root DIR)" >&2; exit 1; fi

install -D -m 0755 "$BIN" "$ROOT/usr/local/bin/vpnit"
install -d -m 0750 "$ROOT/etc/vpnit"
install -D -m 0644 "$SRC/deploy/vpnit@.service" "$ROOT/etc/systemd/system/vpnit@.service"
install -D -m 0644 "$SRC/deploy/vpnit-firewall.service" "$ROOT/etc/systemd/system/vpnit-firewall.service"
install -m 0644 "$SRC/deploy/server.conf.example" "$ROOT/etc/vpnit/server.conf.example"
install -D -m 0644 "$SRC/deploy/vpnit-web.service" "$ROOT/etc/systemd/system/vpnit-web.service"
install -D -m 0644 "$SRC/deploy/caddy.service" "$ROOT/etc/systemd/system/caddy.service"
install -m 0644 "$SRC/deploy/web.conf.example" "$ROOT/etc/vpnit/web.conf.example"
install -D -m 0644 "$SRC/deploy/Caddyfile.example" "$ROOT/etc/caddy/Caddyfile.example"

if [[ -n "$ROOT" ]]; then
  echo "staged into $ROOT:"; (cd "$ROOT" && find . -type f -o -type d | sort | sed 's|^\.||' | grep -v '^$')
  exit 0
fi

if ! id vpnit >/dev/null 2>&1; then
  useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin vpnit
  echo "created system user vpnit"
fi
chgrp vpnit /etc/vpnit
# Peer database directory: written by the CLI (root) and the sign-up site (group vpnit), read by the tunnel.
install -d -m 0770 -g vpnit /var/lib/vpnit
chgrp vpnit /var/lib/vpnit && chmod 0770 /var/lib/vpnit
for f in /var/lib/vpnit/*.db; do [[ -e $f ]] && chgrp vpnit "$f" && chmod 0660 "$f"; done
if [[ -x /usr/local/bin/caddy ]] && ! id caddy >/dev/null 2>&1; then
  useradd --system --no-create-home --home-dir /var/lib/caddy --shell /usr/sbin/nologin caddy
  echo "created system user caddy"
fi
systemctl daemon-reload

cat <<'EOF'
Installed. Next steps:
  1. Firewall/NAT:  sudo scripts/server-setup.sh --wan ens5 --ssh-from <your-ip>/32
                    sudo systemctl enable --now vpnit-firewall
  2. Keys/config:   umask 077; vpnit genkey | sudo tee /etc/vpnit/server.key | vpnit pubkey
                    write /etc/vpnit/server.conf (see server.conf.example), then:
                    sudo chgrp vpnit /etc/vpnit/server.conf && sudo chmod 0640 /etc/vpnit/server.conf
  3. Start:         sudo systemctl enable --now vpnit@server
                    sudo vpnit status;  journalctl -u vpnit@server -f
EOF
