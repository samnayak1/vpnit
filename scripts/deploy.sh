#!/usr/bin/env bash
# One command for each deploy step in deploy/EC2.md. Run it on YOUR machine (Linux or WSL2), from the repo.
# It talks to the server over SSH; nothing needs to be typed on the server.
#
#   scripts/deploy.sh config                 save the server's IP, your SSH key and (optional) domain in .deploy.env
#   scripts/deploy.sh build                  build the native binary and check it will run on Amazon Linux 2023
#   scripts/deploy.sh setup                  first time: swap, nftables, install, firewall/NAT, server.conf, start
#   scripts/deploy.sh update [--build]       copy the current build to the server and restart (rebuild first with --build)
#
#   scripts/deploy.sh add <name> [--pubkey KEY]   add a client, print its invite
#   scripts/deploy.sh list | status               clients / tunnel status
#   scripts/deploy.sh remove <name>               remove a client
#
#   scripts/deploy.sh web                    sign-up site: web.conf, ports 80/443, Caddy (EC2.md section 8)
#   scripts/deploy.sh approve <email>        add a user to the Cognito group (needs the aws CLI)
#   scripts/deploy.sh revoke <email>         remove all their devices and take them out of the group
#
#   scripts/deploy.sh ssh                    open a shell on the server
#   scripts/deploy.sh logs [vpn|web|caddy]   follow a service's log
#
# Still done by hand (once): create the Lightsail instance, attach the static IP, set its firewall (EC2.md 1-3);
# for the sign-up site also the DNS records and the Cognito user pool (EC2.md 8.1-8.3).
#
# Set DEPLOY_DRY=1 to print the script that would run on the server instead of running it.
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENV_FILE="${DEPLOY_ENV:-$REPO/.deploy.env}"
SERVER="" KEY="" DOMAIN="" SSH_USER="ec2-user" ISSUER="" GROUP="vpn-users"
# shellcheck disable=SC1090
[[ -f "$ENV_FILE" ]] && source "$ENV_FILE"

die() { echo "deploy: $*" >&2; exit 1; }
say() { printf '\n\033[1m== %s\033[0m\n' "$*"; }

need_config() {
  [[ -n "$SERVER" && -n "$KEY" ]] || die "run 'scripts/deploy.sh config' first"
  [[ -f "$KEY" ]] || die "SSH key $KEY not found (run 'scripts/deploy.sh config' again)"
}

SSH_OPTS=(-o StrictHostKeyChecking=accept-new -o ConnectTimeout=15 -o ServerAliveInterval=30)
ssh_() { ssh -i "$KEY" "${SSH_OPTS[@]}" "$SSH_USER@$SERVER" "$@"; }
scp_() { scp -q -i "$KEY" "${SSH_OPTS[@]}" "$@"; }

# Runs a bash script as root on the server. Variables are passed as "NAME=value" before the script and travel
# inside the script on stdin, so secrets never appear on a command line. The body is wrapped in { } so bash reads
# all of it before running anything (commands that read stdin can't swallow the rest of the script).
remote() {
  local script="set -euo pipefail"$'\n'
  while [[ $# -gt 1 ]]; do
    script+="declare -- ${1%%=*}=$(printf '%q' "${1#*=}")"$'\n'
    shift
  done
  script+="{"$'\n'"$1"$'\n'"}"$'\n'
  if [[ "${DEPLOY_DRY:-0}" == 1 ]]; then printf '%s' "$script"; return; fi
  printf '%s' "$script" | ssh_ "sudo bash -s"
}

# `vpnit <args>` on the server, with a terminal so colours and prompts work.
vpnit_() {
  local q; q=$(printf ' %q' "$@")
  ssh_ -t "sudo /usr/local/bin/vpnit$q"
}

save_config() {
  {
    echo "# scripts/deploy.sh settings (not committed: .gitignore). No secrets in here."
    for v in SERVER KEY DOMAIN SSH_USER ISSUER GROUP; do printf '%s=%q\n' "$v" "${!v}"; done
  } > "$ENV_FILE"
  echo "saved $ENV_FILE"
}

ask() { # ask VAR "question" : prompt with the current value as default
  local cur="${!1}" ans
  read -r -p "$2${cur:+ [$cur]}: " ans
  printf -v "$1" '%s' "${ans:-$cur}"
}

# =====================================================================================================

cmd_config() {
  ask SERVER "Server static IP"
  ask KEY "SSH private key (.pem) path"
  ask SSH_USER "SSH user"
  ask DOMAIN "Your domain for vpnit.<domain> / join-vpnit.<domain> (empty: use the IP)"
  KEY="${KEY/#\~/$HOME}"
  [[ -f "$KEY" ]] || die "no file at $KEY"
  KEY="$(cd "$(dirname "$KEY")" && pwd)/$(basename "$KEY")"
  if [[ "$KEY" == /mnt/* ]]; then
    # Windows drives in WSL ignore chmod, and ssh refuses keys others can read: keep a copy in ~/.ssh.
    install -d -m 0700 "$HOME/.ssh"
    install -m 0400 "$KEY" "$HOME/.ssh/$(basename "$KEY")"
    KEY="$HOME/.ssh/$(basename "$KEY")"
    echo "copied the key to $KEY (chmod works there)"
  fi
  [[ "$(stat -c %a "$KEY")" =~ ^[46]00$ ]] || { chmod 400 "$KEY"; echo "chmod 400 $KEY"; }
  save_config
  echo "testing SSH..."
  ssh_ 'echo "connected to $(hostname): $(. /etc/os-release; echo "$PRETTY_NAME"), $(uname -m)"'
}

cmd_build() {
  say "Building the native binary (takes a few minutes)"
  (cd "$REPO" && JAVA_HOME="${JAVA_HOME:-$HOME/.local/graalvm}" mvn -q -B -Pnative package)
  local bin="$REPO/target/vpnit-native"
  "$bin" selftest | tail -1
  file "$bin" | grep -q 'x86-64' || die "$bin is not an x86-64 binary"
  if command -v objdump >/dev/null; then
    local g; g=$(objdump -T "$bin" | grep -oE 'GLIBC_[0-9.]+' | sort -uV | tail -1)
    [[ "$(printf '%s\n' "$g" GLIBC_2.34 | sort -V | tail -1)" == GLIBC_2.34 ]] \
      || die "the binary needs $g, but Amazon Linux 2023 has GLIBC_2.34"
    echo "needs $g: OK for Amazon Linux 2023"
  fi
}

copy_files() {
  [[ -x "$REPO/target/vpnit-native" ]] || die "no target/vpnit-native: run 'scripts/deploy.sh build' first"
  say "Copying the binary, deploy/ and scripts/ to $SERVER"
  ssh_ 'mkdir -p ~/vpnit/target'
  scp_ "$REPO/target/vpnit-native" "$SSH_USER@$SERVER:vpnit/target/"
  scp_ -r "$REPO/deploy" "$REPO/scripts" "$SSH_USER@$SERVER:vpnit/"
}

# On the server: the internet interface, and the firewall/NAT with 80/443 open once the sign-up site is set up.
FIREWALL='
WAN=$(ip route show default | awk "{for(i=1;i<=NF;i++) if(\$i==\"dev\"){print \$(i+1); exit}}")
[[ -n "$WAN" ]] || { echo "no default route?" >&2; exit 1; }
ALLOW=(); [[ -f /etc/vpnit/web.conf ]] && ALLOW=(--allow-tcp 80,443)
scripts/server-setup.sh --wan "$WAN" --tun vpnit0 "${ALLOW[@]}"
systemctl enable -q vpnit-firewall
'

cmd_setup() {
  need_config
  local ep="$SERVER"
  if [[ -n "$DOMAIN" ]]; then
    if check_dns "vpnit.$DOMAIN"; then ep="vpnit.$DOMAIN"
    else echo "  using the IP in invites for now; 'scripts/deploy.sh web' switches to the name later."; fi
  fi
  [[ "${DEPLOY_DRY:-0}" == 1 ]] || copy_files
  say "Setting up the server"
  remote "DIR=/home/$SSH_USER/vpnit" "ENDPOINT=$ep" '
cd "$DIR"
if [[ -z "$(swapon --show)" ]]; then
  if [[ ! -f /swapfile ]]; then
    fallocate -l 1G /swapfile 2>/dev/null || dd if=/dev/zero of=/swapfile bs=1M count=1024 status=none
    chmod 600 /swapfile && mkswap /swapfile >/dev/null
  fi
  swapon /swapfile
  grep -q "^/swapfile " /etc/fstab || echo "/swapfile none swap defaults 0 0" >> /etc/fstab
  echo "swap: 1 GiB at /swapfile (dnf needs it on 512 MB)"
fi
command -v nft >/dev/null || { echo "installing nftables..."; dnf install -y -q nftables </dev/null; }
scripts/install.sh >/dev/null && echo "installed vpnit $(/usr/local/bin/vpnit selftest | tail -1)"
'"$FIREWALL"'
if [[ ! -f /etc/vpnit/server.conf ]]; then
  ( umask 077
    printf "[Interface]\nPrivateKey = %s\nAddress = 10.99.0.1/24\nListenPort = 51820\nName = vpnit0\nPublicEndpoint = %s:51820\n" \
      "$(/usr/local/bin/vpnit genkey)" "$ENDPOINT" > /etc/vpnit/server.conf )
  chgrp vpnit /etc/vpnit/server.conf && chmod 0640 /etc/vpnit/server.conf
  echo "wrote /etc/vpnit/server.conf (PublicEndpoint = $ENDPOINT:51820)"
else
  echo "keeping the existing /etc/vpnit/server.conf"
fi
systemctl enable -q vpnit@server
systemctl restart vpnit@server
sleep 1
/usr/local/bin/vpnit status
'
  say "Done. Add a client with: scripts/deploy.sh add <name>"
}

cmd_update() {
  need_config
  [[ "${1:-}" == --build ]] && cmd_build
  copy_files
  say "Installing and restarting"
  remote "DIR=/home/$SSH_USER/vpnit" '
cd "$DIR"
scripts/install.sh >/dev/null && echo "installed vpnit $(/usr/local/bin/vpnit selftest | tail -1)"
for s in vpnit@server vpnit-web caddy; do
  if systemctl is-enabled -q "$s" 2>/dev/null; then systemctl restart "$s"; echo "restarted $s"; fi
done
sleep 1
/usr/local/bin/vpnit status
'
}

check_dns() { # check_dns <name>: does it resolve to SERVER?
  local got; got=$(getent ahostsv4 "$1" | awk '{print $1; exit}' || true)
  if [[ "$got" == "$SERVER" ]]; then echo "DNS: $1 -> $SERVER  OK"; return 0; fi
  echo "DNS: $1 -> ${got:-(nothing)}, expected $SERVER. Add an A record (EC2.md 8.1); it can take a few minutes."
  return 1
}

cmd_web() {
  need_config
  [[ -n "$DOMAIN" ]] || ask DOMAIN "Your domain (the site will be join-vpnit.<domain>)"
  [[ -n "$DOMAIN" ]] || die "the sign-up site needs a domain"
  local join="join-vpnit.$DOMAIN" dns_ok=1
  say "Checking DNS"
  check_dns "$join" || dns_ok=0
  check_dns "vpnit.$DOMAIN" || dns_ok=0
  [[ $dns_ok == 1 ]] || die "fix DNS first (Caddy can't get a certificate without it)"

  say "Cognito (EC2.md 8.3: create the user pool and app client first)"
  echo "Callback URL in Cognito must be:   https://$join/callback"
  echo "Sign-out URL in Cognito must be:   https://$join/"
  local region pool="" client_id client_secret
  [[ -z "$ISSUER" ]] || pool=${ISSUER##*/}
  ask pool "User pool ID (e.g. us-east-1_AbCdEf123)"
  region=${pool%%_*}
  ISSUER="https://cognito-idp.$region.amazonaws.com/$pool"
  ask GROUP "Group that approves users"
  read -r -p "App client ID: " client_id
  read -r -s -p "App client secret (not shown, not saved locally): " client_secret; echo
  [[ -n "$client_id" && -n "$client_secret" ]] || die "client ID and secret are required"
  # Cognito IDs and secrets are plain letters and digits. Anything else is usually an arrow key or a terminal paste
  # escape typed into the hidden prompt; Cognito would then answer every sign-in with invalid_client_secret.
  client_id="${client_id//[[:space:]]/}"; client_secret="${client_secret//[[:space:]]/}"
  [[ "$client_id" =~ ^[A-Za-z0-9]+$ ]] || die "the client ID has characters other than letters and digits; copy it again"
  [[ "$client_secret" =~ ^[A-Za-z0-9]+$ ]] \
    || die "the client secret has characters other than letters and digits (an arrow key or paste escape?); run 'web' again and paste only"
  echo "client secret: ${#client_secret} characters"
  save_config

  [[ "${DEPLOY_DRY:-0}" == 1 ]] || copy_files
  say "Setting up the site on the server"
  remote "DIR=/home/$SSH_USER/vpnit" "DOMAIN=$DOMAIN" "ISSUER=$ISSUER" "CLIENT_ID=$client_id" \
         "CLIENT_SECRET=$client_secret" "GROUP=$GROUP" '
cd "$DIR"
scripts/install.sh >/dev/null
/usr/local/bin/vpnit oidc-check "$ISSUER"

( umask 027
  cat > /etc/vpnit/web.conf.new <<EOF
# Written by scripts/deploy.sh web. Contains the app client secret: root:vpnit 0640.
[Web]
PublicUrl = https://join-vpnit.$DOMAIN
Listen = 127.0.0.1:3000
Issuer = $ISSUER
ClientId = $CLIENT_ID
ClientSecret = $CLIENT_SECRET
RequiredGroup = $GROUP
MaxDevices = 3
ServerConfig = /etc/vpnit/server.conf
EOF
)
chgrp vpnit /etc/vpnit/web.conf.new && chmod 0640 /etc/vpnit/web.conf.new && mv /etc/vpnit/web.conf.new /etc/vpnit/web.conf
echo "wrote /etc/vpnit/web.conf"
'"$FIREWALL"'
if ! grep -q "^PublicEndpoint = vpnit.$DOMAIN:" /etc/vpnit/server.conf; then
  sed -i "s/^PublicEndpoint = .*/PublicEndpoint = vpnit.$DOMAIN:51820/" /etc/vpnit/server.conf
  systemctl restart vpnit@server
  echo "invites now use vpnit.$DOMAIN:51820 (existing clients keep working)"
fi

if [[ ! -x /usr/local/bin/caddy ]]; then
  echo "installing Caddy..."
  command -v tar >/dev/null || dnf install -y -q tar </dev/null
  V=$(curl -fsSL https://api.github.com/repos/caddyserver/caddy/releases/latest | sed -n "s/.*\"tag_name\": *\"v\([^\"]*\)\".*/\1/p")
  [[ -n "$V" ]] || { echo "could not find the latest Caddy release" >&2; exit 1; }
  T=$(mktemp -d); trap "rm -rf $T" EXIT
  ( cd "$T"
    curl -fsSLO "https://github.com/caddyserver/caddy/releases/download/v$V/caddy_${V}_linux_amd64.tar.gz"
    curl -fsSLO "https://github.com/caddyserver/caddy/releases/download/v$V/caddy_${V}_checksums.txt"
    sha512sum --quiet --ignore-missing -c "caddy_${V}_checksums.txt"
    tar xzf "caddy_${V}_linux_amd64.tar.gz" caddy
    install -m 0755 caddy /usr/local/bin/caddy )
  echo "Caddy $V installed (checksum verified)"
  scripts/install.sh >/dev/null   # creates the caddy user now that Caddy exists
fi
install -d -m 0755 /etc/caddy
sed "s/example\.com/$DOMAIN/" deploy/Caddyfile.example > /etc/caddy/Caddyfile

systemctl enable -q vpnit-web caddy
systemctl restart vpnit-web caddy
for i in $(seq 20); do curl -fs -H "Host: join-vpnit.$DOMAIN" http://127.0.0.1:3000/healthz >/dev/null && break; sleep 0.5; done
journalctl -u vpnit-web -n 3 --no-pager -o cat
'
  [[ "${DEPLOY_DRY:-0}" == 1 ]] && return
  say "Checking https://$join (the first certificate can take up to a minute)"
  local i
  for i in $(seq 12); do
    if curl -fsS -o /dev/null "https://$join/healthz" 2>/dev/null; then
      echo "https://$join is up."
      echo "If it doesn't load: is TCP 80 and 443 open in the Lightsail firewall (EC2.md 8.2)?  scripts/deploy.sh logs caddy"
      return
    fi
    sleep 5
  done
  echo "https://$join isn't answering yet. Check that TCP 80 and 443 are open in the Lightsail firewall (EC2.md 8.2),"
  echo "then: scripts/deploy.sh logs caddy"
}

cognito() { # cognito <admin-add-user-to-group|admin-remove-user-from-group> <email>
  [[ -n "$ISSUER" ]] || die "run 'scripts/deploy.sh web' first (it saves the user pool)"
  local pool=${ISSUER##*/} region
  region=${pool%%_*}
  if ! command -v aws >/dev/null; then
    echo "No aws CLI here. In the Cognito console: user pool $pool -> Users -> $2 -> group $GROUP."
    return 1
  fi
  aws cognito-idp "$1" --region "$region" --user-pool-id "$pool" --username "$2" --group-name "$GROUP"
}

cmd_approve() {
  [[ $# == 1 ]] || die "usage: scripts/deploy.sh approve <email>"
  cognito admin-add-user-to-group "$1" && echo "$1 is in $GROUP. They sign out and in again on the site to add devices."
}

cmd_revoke() {
  [[ $# == 1 ]] || die "usage: scripts/deploy.sh revoke <email>"
  need_config
  vpnit_ peer remove --owner "$1"
  cognito admin-remove-user-from-group "$1" && echo "$1 removed from $GROUP." || true
}

cmd_logs() {
  need_config
  local unit
  case "${1:-vpn}" in
    vpn) unit=vpnit@server ;; web) unit=vpnit-web ;; caddy) unit=caddy ;; firewall) unit=vpnit-firewall ;;
    *) die "usage: scripts/deploy.sh logs [vpn|web|caddy|firewall]" ;;
  esac
  ssh_ -t "sudo journalctl -u $unit -n 50 -f"
}

case "${1:-help}" in
  config) cmd_config ;;
  build) cmd_build ;;
  setup) cmd_setup ;;
  update) shift; cmd_update "$@" ;;
  add) shift; [[ $# -ge 1 ]] || die "usage: scripts/deploy.sh add <name> [--pubkey KEY]"; need_config; vpnit_ peer add "$@" ;;
  list) shift; need_config; vpnit_ peer list "$@" ;;
  remove) shift; [[ $# == 1 ]] || die "usage: scripts/deploy.sh remove <name>"; need_config; vpnit_ peer remove "$1" ;;
  status) need_config; vpnit_ status ;;
  web) cmd_web ;;
  approve) shift; cmd_approve "$@" ;;
  revoke) shift; cmd_revoke "$@" ;;
  ssh) need_config; ssh_ ;;
  logs) shift; cmd_logs "$@" ;;
  help|-h|--help) sed -n '2,25p' "$0" | sed 's/^# \{0,1\}//' ;;
  *) die "unknown command '$1' (scripts/deploy.sh help)" ;;
esac
