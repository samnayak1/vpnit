#!/usr/bin/env bash
# Prepares a Linux host (e.g. an EC2 instance) to be a vpnit server:
#   1. sysctl: IP forwarding on, ICMP redirects off          -> /etc/sysctl.d/99-vpnit.conf
#   2. nftables table "inet vpnit": firewall, forwarding, NAT, MSS clamping -> /etc/vpnit/firewall.nft
#
# It only touches its own table ("inet vpnit"), never `flush ruleset`, so existing rules (ufw, docker, ...) stay.
# Note: with several tables hooked into "input", a packet must be accepted by ALL of them. This table's input
# policy is DROP, so any other service on this host needs its port added with --allow-tcp/--allow-udp.
#
# usage: sudo scripts/server-setup.sh --wan ens5 [options]
#   --wan IFACE          internet-facing interface (EC2: usually ens5; check `ip route show default`)   required
#   --subnet CIDR        VPN subnet to NAT (default 10.99.0.0/24)
#   --tun NAME           vpnit interface name (default vpnit0)
#   --port PORT          vpnit UDP port (default 51820)
#   --portal-port PORT   TCP port of `vpnit portal`, allowed only from the VPN interface (default 8080; 0 = none)
#   --ssh-from CIDR      only allow SSH from here (default: from anywhere; restrict it in the security group too)
#   --allow-tcp PORTS    extra TCP ports to open, comma separated (e.g. 80,443)
#   --allow-udp PORTS    extra UDP ports to open
#   --no-client-to-client  forbid VPN clients from reaching each other
#   --dry-run            print what would be written/applied and change nothing
#
# Lockout safety: test from a second SSH session before closing your first one. On EC2 keep Session Manager or the
# serial console available. Undo: sudo nft delete table inet vpnit
set -euo pipefail

WAN="" SUBNET=10.99.0.0/24 TUN=vpnit0 PORT=51820 PORTAL=8080 SSH_FROM="" ALLOW_TCP="" ALLOW_UDP="" C2C=1 DRY=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --wan) WAN=$2; shift 2 ;;
    --subnet) SUBNET=$2; shift 2 ;;
    --tun) TUN=$2; shift 2 ;;
    --port) PORT=$2; shift 2 ;;
    --portal-port) PORTAL=$2; shift 2 ;;
    --ssh-from) SSH_FROM=$2; shift 2 ;;
    --allow-tcp) ALLOW_TCP=$2; shift 2 ;;
    --allow-udp) ALLOW_UDP=$2; shift 2 ;;
    --no-client-to-client) C2C=0; shift ;;
    --dry-run) DRY=1; shift ;;
    -h|--help) sed -n '2,26p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done
[[ -n "$WAN" ]] || { echo "--wan is required (try: ip route show default)" >&2; exit 2; }
if [[ $DRY == 0 ]]; then
  [[ $EUID == 0 ]] || { echo "run as root (or use --dry-run)" >&2; exit 1; }
  command -v nft >/dev/null || { echo "nft not found: apt install nftables / dnf install nftables" >&2; exit 1; }
  ip link show "$WAN" >/dev/null 2>&1 || { echo "interface $WAN does not exist" >&2; exit 1; }
fi

ssh_rule="tcp dport 22 accept"
[[ -n "$SSH_FROM" ]] && ssh_rule="ip saddr $SSH_FROM tcp dport 22 accept"
extra_rules=""
[[ "$PORTAL" != 0 ]] && extra_rules+="        iifname \"$TUN\" tcp dport $PORTAL accept   # vpnit portal: VPN clients only, never the internet"$'\n'
[[ -n "$ALLOW_TCP" ]] && extra_rules+="        tcp dport { $ALLOW_TCP } accept"$'\n'
[[ -n "$ALLOW_UDP" ]] && extra_rules+="        udp dport { $ALLOW_UDP } accept"$'\n'
c2c_rule="iifname \"$TUN\" oifname \"$TUN\" accept      # client <-> client through the server"
[[ $C2C == 0 ]] && c2c_rule="# client-to-client disabled (--no-client-to-client)"

SYSCTL=$(cat <<EOF
# Written by vpnit scripts/server-setup.sh
# Route packets between the VPN interface and the internet.
net.ipv4.ip_forward = 1
# No ICMP redirects: when forwarding client->client the packet leaves the interface it came in on, and the kernel
# would otherwise tell the client to "send it directly", which is meaningless on a tunnel. The kernel sends them if
# "all" OR the interface's own setting allows it; new interfaces (like vpnit0) copy "default".
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
EOF
)

NFT=$(cat <<EOF
#!/usr/sbin/nft -f
# Written by vpnit scripts/server-setup.sh. Load with: nft -f /etc/vpnit/firewall.nft
# Re-loadable: the first two lines make sure the table exists, then delete it, so we never stack duplicates.
table inet vpnit {}
delete table inet vpnit

table inet vpnit {
    # ---- traffic addressed to this host
    chain input {
        type filter hook input priority filter; policy drop;
        ct state established,related accept   # replies to connections we started, and their ICMP errors
        ct state invalid drop
        iif lo accept
        meta l4proto { icmp, ipv6-icmp } accept   # ping, PMTU discovery ("fragmentation needed"), IPv6 ND
        $ssh_rule
        udp dport $PORT accept               # the tunnel; unauthenticated packets are dropped by vpnit itself
${extra_rules}    }

    # ---- traffic routed through this host (decrypted VPN packets)
    chain forward {
        type filter hook forward priority filter; policy drop;
        # MSS clamping must come BEFORE the "established" accept, or the server's SYN-ACK (already "established")
        # would skip it. Clamping to the route MTU makes TCP segments fit the tunnel without relying on PMTUD.
        iifname "$TUN" tcp flags syn tcp option maxseg size set rt mtu
        oifname "$TUN" tcp flags syn tcp option maxseg size set rt mtu
        ct state established,related accept   # replies coming back from the internet
        ct state invalid drop
        iifname "$TUN" oifname "$WAN" accept     # VPN clients -> internet (the internet can't start connections in)
        $c2c_rule
    }

    # ---- NAT: VPN clients appear to the internet as this host
    chain postrouting {
        type nat hook postrouting priority srcnat;
        ip saddr $SUBNET oifname "$WAN" masquerade
    }
}
EOF
)

if [[ $DRY == 1 ]]; then
  echo "### /etc/sysctl.d/99-vpnit.conf"; echo "$SYSCTL"; echo
  echo "### /etc/vpnit/firewall.nft";     echo "$NFT"
  exit 0
fi

echo "$SYSCTL" > /etc/sysctl.d/99-vpnit.conf
sysctl -q -p /etc/sysctl.d/99-vpnit.conf
echo "sysctl: forwarding on, redirects off (persisted in /etc/sysctl.d/99-vpnit.conf)"

install -d -m 0755 /etc/vpnit
echo "$NFT" > /etc/vpnit/firewall.nft
nft -c -f /etc/vpnit/firewall.nft   # syntax check first: a broken file must not half-apply
nft -f /etc/vpnit/firewall.nft
echo "nftables: table inet vpnit loaded from /etc/vpnit/firewall.nft"
echo
echo "To load it at every boot: sudo systemctl enable vpnit-firewall   (installed by scripts/install.sh)"
echo "Check with: nft list table inet vpnit     Undo: nft delete table inet vpnit"
