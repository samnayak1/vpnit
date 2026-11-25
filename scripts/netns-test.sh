#!/usr/bin/env bash
# End-to-end test: two vpnit instances in two network namespaces, joined by a veth pair ("the internet"),
# then ping through the tunnel.
#
#   ns A (this shell)                          ns B
#   tun: 10.99.0.1  ── vpnit ──UDP──► veth ──► vpnit ── tun: 10.99.0.2
#   veth: 192.168.77.1                         veth: 192.168.77.2
#
# Needs no sudo: it re-runs itself inside an unprivileged user namespace (`unshare -r`), where it is
# "root" for networking purposes only. Also works when run as real root.
#
# usage: scripts/netns-test.sh [plain]
set -euo pipefail

MODE="${1:-plain}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VPNIT="$ROOT/vpnit"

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

wait_for_iface() { # <ns-runner> <ifname>
  for _ in $(seq 1 50); do
    if $1 ip link show "$2" 2>/dev/null | grep -q 'state UNKNOWN\|state UP'; then return 0; fi
    sleep 0.1
  done
  echo "interface $2 did not come up"; return 1
}

case "$MODE" in
  plain)
    inB "$VPNIT" plain tunB 10.99.0.2/24 51820 192.168.77.1:51820 >"$WORK/b.log" 2>&1 &
    PIDS+=($!)
    "$VPNIT" plain tunA 10.99.0.1/24 51820 192.168.77.2:51820 >"$WORK/a.log" 2>&1 &
    PIDS+=($!)
    wait_for_iface "" tunA
    wait_for_iface inB tunB
    ;;
  *) echo "unknown mode: $MODE"; exit 2 ;;
esac

echo "== ping 10.99.0.2 through the tunnel ($MODE)"
if ping -c 3 -W 2 10.99.0.2; then
  echo "PASS"
else
  echo "FAIL"; echo "--- A log"; cat "$WORK/a.log"; echo "--- B log"; cat "$WORK/b.log"; exit 1
fi
