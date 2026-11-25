#!/usr/bin/env bash
# End-to-end test: two vpnit instances in two network namespaces, joined by a veth pair ("the internet"),
# then ping through the tunnel while sniffing the veth to check what an eavesdropper would see.
#
#   ns A ("client", this shell)                ns B ("server")
#   tunA: 10.99.0.1 ── vpnit ──UDP──► veth ──► vpnit ── tunB: 10.99.0.2
#   vethA: 192.168.77.1                        vethB: 192.168.77.2
#
# Needs no sudo: it re-runs itself inside an unprivileged user namespace (`unshare -r`), where it is
# "root" for networking purposes only. Also works when run as real root.
#
# usage: scripts/netns-test.sh [encrypted|plain]      (default: encrypted)
set -euo pipefail

MODE="${1:-encrypted}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VPNIT="$ROOT/vpnit"
PATTERN=deadbeefcafef00d   # ping fills its payload with this; we look for it on the wire

if [[ -z "${VPNIT_IN_NS:-}" ]]; then
  [[ -f "$ROOT/target/vpnit.jar" ]] || { echo "build first: mvn -q package -DskipTests"; exit 1; }
  exec unshare --user --map-root-user --net --fork env VPNIT_IN_NS=1 "$0" "$@"
fi

WORK="$(mktemp -d)"
PIDS=()
cleanup() {
  for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
  rm -rf "$WORK"
}
trap cleanup EXIT

# --- namespace B: a nested network namespace kept alive by a sleeping process
unshare --net sleep infinity &
B_PID=$!
PIDS+=("$B_PID")
sleep 0.2
inB() { nsenter --target "$B_PID" --net -- "$@"; }

# --- the "physical" link between A and B
ip link set lo up
inB ip link set lo up
ip link add vethA type veth peer name vethB
ip link set vethB netns "$B_PID"
ip addr add 192.168.77.1/24 dev vethA && ip link set vethA up
inB ip addr add 192.168.77.2/24 dev vethB
inB ip link set vethB up

wait_for_iface() { # <runner-or-empty> <ifname>
  for _ in $(seq 1 100); do
    if $1 ip link show "$2" 2>/dev/null | grep -q 'state UNKNOWN\|state UP'; then return 0; fi
    sleep 0.1
  done
  echo "interface $2 did not come up"; cat "$WORK"/*.log; return 1
}

case "$MODE" in
  plain)
    inB "$VPNIT" plain tunB 10.99.0.2/24 51820 192.168.77.1:51820 >"$WORK/b.log" 2>&1 &
    PIDS+=($!)
    "$VPNIT" plain tunA 10.99.0.1/24 51820 192.168.77.2:51820 >"$WORK/a.log" 2>&1 &
    PIDS+=($!)
    EXPECT=FOUND
    ;;
  encrypted)
    A_PRIV=$("$VPNIT" genkey); A_PUB=$(echo "$A_PRIV" | "$VPNIT" pubkey)
    B_PRIV=$("$VPNIT" genkey); B_PUB=$(echo "$B_PRIV" | "$VPNIT" pubkey)
    cat >"$WORK/server.conf" <<EOF
[Interface]
PrivateKey = $B_PRIV
Address = 10.99.0.2/24
ListenPort = 51820
Name = tunB

[Peer]
PublicKey = $A_PUB
AllowedIPs = 10.99.0.1/32
EOF
    cat >"$WORK/client.conf" <<EOF
[Interface]
PrivateKey = $A_PRIV
Address = 10.99.0.1/24
Name = tunA

[Peer]
PublicKey = $B_PUB
AllowedIPs = 10.99.0.2/32
Endpoint = 192.168.77.2:51820
PersistentKeepalive = 25
EOF
    inB "$VPNIT" -v up "$WORK/server.conf" >"$WORK/b.log" 2>&1 &
    PIDS+=($!)
    "$VPNIT" -v up "$WORK/client.conf" >"$WORK/a.log" 2>&1 &
    PIDS+=($!)
    EXPECT=absent
    ;;
  *) echo "unknown mode: $MODE"; exit 2 ;;
esac

wait_for_iface "" tunA
wait_for_iface inB tunB

echo "== ping 10.99.0.2 through the tunnel ($MODE), sniffing vethA for the ping payload"
python3 "$ROOT/scripts/sniff.py" vethA 4 "$PATTERN" >"$WORK/sniff.out" &
SNIFF=$!
sleep 0.3
ok=1
ping -c 3 -W 2 -p "$PATTERN" 10.99.0.2 || ok=0
# A larger ping exercises near-MTU packets (1372 + 28 = 1400 bytes inside a 1420-MTU tunnel).
ping -c 2 -W 2 -s 1372 -M do 10.99.0.2 >/dev/null || { echo "large ping failed"; ok=0; }
wait "$SNIFF"
SNIFFED=$(cat "$WORK/sniff.out")
echo "sniffer on vethA: $SNIFFED (expected: pattern $EXPECT)"
[[ "$SNIFFED" == *"pattern $EXPECT"* ]] || ok=0

if [[ $ok == 1 ]]; then
  echo "PASS"
else
  echo "FAIL"; echo "--- A log"; cat "$WORK/a.log"; echo "--- B log"; cat "$WORK/b.log"; exit 1
fi
if [[ "$MODE" == encrypted ]]; then echo "--- client log"; cat "$WORK/a.log"; fi
