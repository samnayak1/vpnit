#!/usr/bin/env bash
# End-to-end tests with real TUN devices in three network namespaces:
#
#        ns A                          ns B ("server")                     ns C
#   vethA 192.168.77.1  <------->  vethB 192.168.77.2
#                                  vethB2 192.168.88.1  <------->  vethC 192.168.88.2
#   tunA  10.99.0.2                tunB  10.99.0.1                 (tunC 10.99.0.3 in multi mode)
#
# Modes:
#   encrypted  A <-> B tunnel; sniff the A-B link to prove the payload is not visible        (default)
#   plain      same with the unencrypted debug tunnel; the payload IS visible
#   multi      A and C are both clients of B; A pings C through B (hub and spoke); `vpnit status` on B
#   full       A is a full-tunnel client (AllowedIPs 0.0.0.0/0); C plays "the internet" behind B.
#              A reaches C only through the tunnel; the rules are removed again when A stops.
#   limited    "full", but vpnit runs with CAP_NET_ADMIN as its only capability (as under systemd)
#   manage     SQLite peer database; `peer import`; `peer add` -> invite; client connects via `vpnit ui`; server restart;
#              admin portal used from a client through the tunnel
#              through the `vpnit ui` web API; disconnect/reconnect; `vpnit peer remove` cuts the client off
#
# Needs no sudo: it re-runs itself inside an unprivileged user namespace (`unshare -r`), where it is
# "root" for networking purposes only. Also works when run as real root.
# VPNIT_BIN=target/vpnit-native runs the tests against the GraalVM native binary.
#
# usage: scripts/netns-test.sh [encrypted|plain|multi|full|limited|manage|all]
set -euo pipefail

MODE="${1:-encrypted}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VPNIT="${VPNIT_BIN:-$ROOT/vpnit}"   # VPNIT_BIN=target/vpnit-native tests the GraalVM native binary
PATTERN=deadbeefcafef00d   # ping fills its payload with this; we look for it on the wire

if [[ "$MODE" == all ]]; then
  for m in plain encrypted multi full limited manage; do "$0" "$m" || exit 1; echo; done
  echo "ALL PASSED"; exit 0
fi

if [[ -z "${VPNIT_IN_NS:-}" ]]; then
  [[ -n "${VPNIT_BIN:-}" || -f "$ROOT/target/vpnit.jar" ]] || { echo "build first: mvn -q package -DskipTests"; exit 1; }
  [[ -z "${VPNIT_BIN:-}" ]] || VPNIT_BIN="$(realpath "$VPNIT_BIN")"; export VPNIT_BIN
  # --pid --mount-proc: a private PID namespace. When this script (its PID 1) exits, the kernel kills every process
  # left in it, so no vpnit instance can outlive the test, however it was started (background subshells,
  # nsenter, ...). A plain `kill $!` on a backgrounded shell function only kills the subshell, not its children.
  exec unshare --user --map-root-user --net --pid --mount-proc --fork env VPNIT_IN_NS=1 "$0" "$@"
fi

WORK="$(mktemp -d)"
export VPNIT_STATE_DIR="$WORK/state"   # peer databases go here instead of /var/lib/vpnit
PIDS=()
cleanup() {
  # SIGTERM everything in our PID namespace except ourselves, so vpnit runs its shutdown hooks (and a tracing agent,
  # if any, writes its output). The namespace teardown on exit is the backstop.
  for p in $(ps -e -o pid=); do
    [[ $p == $$ ]] || kill -TERM "$p" 2>/dev/null || true   # some (e.g. ps itself) have already exited
  done
  sleep 1
  rm -rf "$WORK"
}
trap cleanup EXIT

fail() {
  echo "FAIL: $*"
  for f in "$WORK"/*.log; do echo "--- $(basename "$f")"; cat "$f"; done
  exit 1
}

# ---------------------------------------------------------------------------------------------- topology
unshare --net sleep infinity & B_PID=$!; PIDS+=("$B_PID")
unshare --net sleep infinity & C_PID=$!; PIDS+=("$C_PID")
sleep 0.2
inB() { nsenter --target "$B_PID" --net -- "$@"; }
inC() { nsenter --target "$C_PID" --net -- "$@"; }

ip link set lo up; inB ip link set lo up; inC ip link set lo up
ip link add vethA type veth peer name vethB
ip link set vethB netns "$B_PID"
ip link add vethB2 type veth peer name vethC
ip link set vethB2 netns "$B_PID"
ip link set vethC netns "$C_PID"
ip addr add 192.168.77.1/24 dev vethA; ip link set vethA up
inB ip addr add 192.168.77.2/24 dev vethB; inB ip link set vethB up
inB ip addr add 192.168.88.1/24 dev vethB2; inB ip link set vethB2 up
inC ip addr add 192.168.88.2/24 dev vethC; inC ip link set vethC up
# B is configured like scripts/server-setup.sh does: it routes between interfaces, and doesn't send ICMP redirects
# (the kernel sends them if conf/all OR conf/<dev> allows it, so vpnit's per-device switch alone isn't enough).
inB sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward; echo 0 > /proc/sys/net/ipv4/conf/all/send_redirects;
           echo 0 > /proc/sys/net/ipv4/conf/default/send_redirects'

# ---------------------------------------------------------------------------------------------- helpers
key() { "$VPNIT" genkey; }
pub() { echo "$1" | "$VPNIT" pubkey; }

wait_for_iface() { # <runner-or-empty> <ifname>
  for _ in $(seq 1 100); do
    if $1 ip link show "$2" 2>/dev/null | grep -q 'state UNKNOWN\|state UP'; then return 0; fi
    sleep 0.1
  done
  fail "interface $2 did not come up"
}

# run <name> <runner-or-empty> <args...>: start vpnit in the background, logging to $WORK/<name>.log
WRAP=""   # optional command prefix for vpnit (used by the "limited" mode)
run() {
  local name=$1 runner=$2; shift 2
  mkdir -p "$WORK/run-$name"
  VPNIT_RUN_DIR="$WORK/run-$name" $runner $WRAP "$VPNIT" -v "$@" >"$WORK/$name.log" 2>&1 &
  PIDS+=($!)
  LAST_PID=$!
}

# ping_sniffed <runner-or-empty> <target> <expect FOUND|absent>: ping with a marker payload while sniffing vethA
ping_sniffed() {
  local runner=$1 target=$2 expect=$3
  python3 "$ROOT/scripts/sniff.py" vethA 4 "$PATTERN" >"$WORK/sniff.out" &
  local sniff=$!
  sleep 0.3
  $runner ping -c 3 -W 2 -p "$PATTERN" "$target" || fail "ping $target"
  # Near-MTU packet with Don't Fragment: 1372 + 28 = 1400 bytes inside the 1420-byte tunnel MTU.
  $runner ping -c 2 -W 2 -s 1372 -M do "$target" >/dev/null || fail "large ping $target"
  wait "$sniff"
  echo "sniffer on vethA: $(cat "$WORK/sniff.out") (expected: pattern $expect)"
  grep -q "pattern $expect" "$WORK/sniff.out" || fail "unexpected sniffer result"
}

A_PRIV=$(key); A_PUB=$(pub "$A_PRIV")
B_PRIV=$(key); B_PUB=$(pub "$B_PRIV")
C_PRIV=$(key); C_PUB=$(pub "$C_PRIV")

server_conf() { # <extra peer sections...>
  cat <<EOF
[Interface]
PrivateKey = $B_PRIV
Address = 10.99.0.1/24
ListenPort = 51820
Name = tunB

[Peer]
PublicKey = $A_PUB
AllowedIPs = 10.99.0.2/32
EOF
  for extra in "$@"; do printf '\n%s\n' "$extra"; done
}

client_conf() { # <priv> <address> <name> <allowed-ips> <endpoint>
  cat <<EOF
[Interface]
PrivateKey = $1
Address = $2
Name = $3

[Peer]
PublicKey = $B_PUB
AllowedIPs = $4
Endpoint = $5
PersistentKeepalive = 25
EOF
}

echo "=================== mode: $MODE"
case "$MODE" in
  # -------------------------------------------------------------------------------------------- plain
  plain)
    run b inB plain tunB 10.99.0.1/24 51820 192.168.77.1:51820
    run a "" plain tunA 10.99.0.2/24 51820 192.168.77.2:51820
    wait_for_iface "" tunA; wait_for_iface inB tunB
    ping_sniffed "" 10.99.0.1 FOUND
    ;;

  # -------------------------------------------------------------------------------------------- encrypted
  encrypted)
    server_conf >"$WORK/b.conf"
    client_conf "$A_PRIV" 10.99.0.2/24 tunA 10.99.0.1/32 192.168.77.2:51820 >"$WORK/a.conf"
    run b inB up "$WORK/b.conf"
    run a "" up "$WORK/a.conf"
    wait_for_iface "" tunA; wait_for_iface inB tunB
    ping_sniffed "" 10.99.0.1 absent

    echo "== flood: 5000 x 1000-byte pings, then memory of each vpnit process"
    ping -f -c 5000 -s 1000 -q 10.99.0.1 | grep -E 'transmitted|rtt' || fail "flood ping"
    ps -e -o rss=,args= | grep '[ ]up /' | awk '{printf "  RSS %6.1f MiB  %s\n", $1/1024, $NF}'
    ;;

  # -------------------------------------------------------------------------------------------- multi
  multi)
    server_conf "[Peer]
PublicKey = $C_PUB
AllowedIPs = 10.99.0.3/32" >"$WORK/b.conf"
    # Clients route the whole VPN subnet to the server, so they can reach each other through it.
    client_conf "$A_PRIV" 10.99.0.2/24 tunA 10.99.0.0/24 192.168.77.2:51820 >"$WORK/a.conf"
    client_conf "$C_PRIV" 10.99.0.3/24 tunC 10.99.0.0/24 192.168.88.1:51820 >"$WORK/c.conf"
    run b inB up "$WORK/b.conf"
    run a "" up "$WORK/a.conf"
    run c inC up "$WORK/c.conf"
    wait_for_iface "" tunA; wait_for_iface inB tunB; wait_for_iface inC tunC

    echo "== A -> server";       ping -c 2 -W 2 10.99.0.1 >/dev/null || fail "A -> B"
    echo "== C -> server";       inC ping -c 2 -W 2 10.99.0.1 >/dev/null || fail "C -> B"
    echo "== A -> C via server"; ping_sniffed "" 10.99.0.3 absent

    echo "== vpnit status on the server"
    VPNIT_RUN_DIR="$WORK/run-b" inB "$VPNIT" status tunB | tee "$WORK/status.out"
    [[ $(grep -c 'latest handshake: [0-9]' "$WORK/status.out") == 2 ]] || fail "expected 2 peers with handshakes"
    ;;

  # -------------------------------------------------------------------------------------------- full / limited
  # "limited" is "full" with both vpnit processes (and the `ip` commands they run) restricted to the single
  # capability CAP_NET_ADMIN, which is what the systemd unit grants. Proves nothing else is needed.
  full|limited)
    if [[ "$MODE" == limited ]]; then
      WRAP="setpriv --bounding-set=-all,+net_admin --inh-caps=-all,+net_admin --ambient-caps=-all,+net_admin"
      echo "== vpnit runs with capabilities: CAP_NET_ADMIN only"
    fi
    server_conf >"$WORK/b.conf"
    client_conf "$A_PRIV" 10.99.0.2/24 tunA 0.0.0.0/0 192.168.77.2:51820 >"$WORK/a.conf"
    # C ("the internet") routes replies for the VPN subnet back to B. On EC2, NAT on B does this job instead.
    inC ip route add 10.99.0.0/24 via 192.168.88.1

    echo "== before: A has no route to the internet host"
    if ping -c 1 -W 1 192.168.88.2 >/dev/null 2>&1; then fail "A reached C without the VPN?"; fi

    run b inB up "$WORK/b.conf"
    run a "" up "$WORK/a.conf"
    A_PID=$LAST_PID
    wait_for_iface "" tunA; wait_for_iface inB tunB
    sleep 0.5
    if [[ "$MODE" == limited ]]; then
      pid=$(ps -e -o pid=,args= | grep '[ ]up .*a.conf' | awk '{print $1}' | head -1)
      echo "== capabilities of A's vpnit (pid $pid):"
      grep -E 'CapEff|CapBnd' "/proc/$pid/status" | sed 's/^/   /'
      grep -q 'CapBnd:.*0000000000001000' "/proc/$pid/status" || fail "expected bounding set = CAP_NET_ADMIN only"
    fi

    echo "== policy rules on A"; ip rule | tee "$WORK/rules.out"
    grep -q 'ipproto udp sport' "$WORK/rules.out" || fail "missing own-UDP exception rule"
    echo "== routing decisions on A"
    ip route get 192.168.88.2 | tee /dev/stderr | grep -q 'dev tunA' || fail "internet traffic should use tunA"
    ip route get 192.168.77.2 | tee /dev/stderr | grep -q 'dev vethA' || fail "LAN (server's address) should stay on vethA"

    echo "== A -> internet host through the tunnel"
    ping_sniffed "" 192.168.88.2 absent

    echo "== stopping A: rules must be removed"
    kill -TERM "$A_PID"; wait "$A_PID" 2>/dev/null || true
    if ip rule | grep -q 'lookup 51820\|sport'; then ip rule; fail "rules left behind"; fi
    ip rule
    ;;

  # -------------------------------------------------------------------------------------------- manage
  manage)
    # No Database line: peers go to the default database, $VPNIT_STATE_DIR/b.db (normally /var/lib/vpnit/<name>.db).
    # One "legacy" [Peer] section starts in the file, to test `peer import`.
    cat >"$WORK/b.conf" <<CONF
[Interface]
PrivateKey = $B_PRIV
Address = 10.99.0.1/24
ListenPort = 51820
Name = tunB
PublicEndpoint = 192.168.77.2:51820

[Peer]
Name = legacy
PublicKey = $C_PUB
AllowedIPs = 10.99.0.3/32
CONF
    run b inB up "$WORK/b.conf"
    wait_for_iface inB tunB
    sleep 0.5
    srv() { VPNIT_RUN_DIR="$WORK/run-b" inB "$VPNIT" "$@"; }

    echo "== server: vpnit peer import (file -> SQLite)"
    srv peer import --config "$WORK/b.conf" | tee "$WORK/import.out"
    grep -q 'Moved 1 peer' "$WORK/import.out" || fail "import"
    if grep -q '^\[Peer\]' "$WORK/b.conf"; then fail "[Peer] section still in the file after import"; fi
    [[ -f "$WORK/state/b.db" ]] || fail "default database $WORK/state/b.db not created"

    echo "== server: vpnit peer add alice"
    srv peer add alice --config "$WORK/b.conf" | tee "$WORK/add.out"
    grep -q "no restart needed" "$WORK/add.out" || fail "peer was not added live"
    INVITE=$(grep -o 'vpnit1:[A-Za-z0-9_-]*' "$WORK/add.out")
    [[ -n "$INVITE" ]] || fail "no invite printed"
    grep -q 'saved to database' "$WORK/add.out" || fail "peer not saved to the database"

    echo "== client: vpnit ui"
    run a "" ui --port 7777 --config "$WORK/a.conf"
    for _ in $(seq 1 100); do grep -q '#t=' "$WORK/a.log" && break; sleep 0.1; done
    TOKEN=$(grep -o '#t=[A-Za-z0-9_-]*' "$WORK/a.log" | head -1 | cut -c4-)
    [[ -n "$TOKEN" ]] || fail "ui did not print its URL"
    ui() { curl -sS -H "X-Vpnit-Token: $TOKEN" "$@"; }
    uipost() { ui -X POST -H 'Content-Type: application/x-www-form-urlencoded' "$@"; }
    curl -sS -o /dev/null -w '   page: HTTP %{http_code}\n' http://127.0.0.1:7777/
    [[ $(curl -sS -o /dev/null -w '%{http_code}' http://127.0.0.1:7777/api/state) == 401 ]] || fail "api without token must be 401"
    echo "   api without token: 401 (good)"

    echo "== client: paste invite, connect"
    uipost --data-urlencode "invite=$INVITE" --data-urlencode "mode=split" http://127.0.0.1:7777/api/setup \
      | grep -q '"configured":true' || fail "setup via ui"
    uipost http://127.0.0.1:7777/api/connect | grep -q '"connected":true' || fail "connect via ui"
    wait_for_iface "" vpnit0
    ping -c 3 -W 2 10.99.0.1 >/dev/null || fail "ping server after ui connect"
    echo "   ping 10.99.0.1 through the tunnel: ok"
    echo "   ui state: $(ui http://127.0.0.1:7777/api/state | grep -o '"connected":[a-z]*\|"handshakeSecondsAgo":[0-9-]*' | tr '\n' ' ')"

    echo "== server: vpnit peer list"
    srv peer list --config "$WORK/b.conf" | tee "$WORK/list.out"
    grep -Eq '^alice +10\.99\.0\.2 +192\.168\.77\.1:[0-9]+ +[0-9]+s ago' "$WORK/list.out" || fail "alice not listed with a handshake"
    grep -Eq '^legacy +10\.99\.0\.3 ' "$WORK/list.out" || fail "imported peer missing from the list"

    echo "== client: disconnect (interface must disappear), then reconnect"
    uipost http://127.0.0.1:7777/api/disconnect | grep -q '"connected":false' || fail "disconnect"
    for _ in $(seq 1 30); do ip link show vpnit0 >/dev/null 2>&1 || break; sleep 0.1; done
    if ip link show vpnit0 >/dev/null 2>&1; then fail "vpnit0 still exists after disconnect"; fi
    echo "   vpnit0 gone"
    uipost http://127.0.0.1:7777/api/connect | grep -q '"connected":true' || fail "reconnect: $(ui http://127.0.0.1:7777/api/state)"
    wait_for_iface "" vpnit0
    ping -c 2 -W 2 10.99.0.1 >/dev/null || fail "ping after reconnect"
    echo "   reconnected, ping ok"

    echo "== server restart: peers must come back from the database"
    pkill -TERM -f 'up .*/b\.conf' || true
    for _ in $(seq 1 50); do inB ip link show tunB >/dev/null 2>&1 || break; sleep 0.1; done
    run b inB up "$WORK/b.conf"
    wait_for_iface inB tunB
    # vpnit logs the peer count just after the interface comes up: wait for the line rather than race it.
    for _ in $(seq 1 50); do grep -q '[0-9] peer(s)' "$WORK/b.log" && break; sleep 0.1; done
    grep -q '2 peer(s)' "$WORK/b.log" || fail "server did not load its 2 peers (legacy + alice) from the database"
    ok=0; for _ in $(seq 1 40); do if ping -c 1 -W 1 10.99.0.1 >/dev/null 2>&1; then ok=1; break; fi; done
    [[ $ok == 1 ]] || fail "client did not reconnect after the server restart"
    echo "   server reloaded $(grep -o '[0-9] peer(s)' "$WORK/b.log" | tail -1) from config + database; client reconnected"

    echo "== server: vpnit portal --allow alice (listens on the VPN address 10.99.0.1:8080)"
    # Same runtime directory as the server, so the portal finds its control socket (both use /run/vpnit in production).
    VPNIT_RUN_DIR="$WORK/run-b" inB "$VPNIT" -v portal --config "$WORK/b.conf" --allow alice >"$WORK/portal.log" 2>&1 &
    for _ in $(seq 1 100); do grep -q '#t=' "$WORK/portal.log" && break; sleep 0.1; done
    PTOKEN=$(grep -o '#t=[A-Za-z0-9_-]*' "$WORK/portal.log" | head -1 | cut -c4-)
    [[ -n "$PTOKEN" ]] || fail "portal did not print its URL"
    grep -q 'http://10.99.0.1:8080/' "$WORK/portal.log" || fail "portal should listen on the VPN address"
    portal() { curl -sS -H "X-Vpnit-Token: $PTOKEN" "$@"; }
    echo "   from alice, through the tunnel:"
    page=$(curl -sS http://10.99.0.1:8080/)   # not piped into grep -q: that would SIGPIPE curl under pipefail
    [[ "$page" == *'<title>vpnit portal</title>'* ]] || fail "portal page did not load"
    echo "   page: ok"
    portal http://10.99.0.1:8080/api/clients | grep -q '"name":"alice"' || fail "portal list from alice"
    echo "   list: ok (alice, legacy)"
    portal -X POST -H 'Content-Type: application/x-www-form-urlencoded' --data-urlencode name=phone \
      http://10.99.0.1:8080/api/clients | tee "$WORK/portal-add.json" | grep -q '"invite":"vpnit1:' || fail "portal add: $(cat "$WORK/portal-add.json")"
    grep -q '"applied":true' "$WORK/portal-add.json" || fail "the running server should pick up the new client live: $(cat "$WORK/portal-add.json")"
    echo "   add phone: $(grep -o '"address":"[0-9.]*"' "$WORK/portal-add.json"), invite returned, applied live (no restart)"
    srv peer list --config "$WORK/b.conf" | grep -Eq '^phone +10\.99\.0\.4 ' || fail "CLI should see the client added in the portal"
    echo "   the CLI sees phone too"
    code=$(inB curl -sS -o /dev/null -w '%{http_code}' -H "X-Vpnit-Token: $PTOKEN" http://10.99.0.1:8080/api/clients)
    [[ "$code" == 403 ]] || fail "a request not from alice must be refused (got $code)"
    echo "   request from another address (the server itself): 403 (good)"
    if curl -sS -m 2 -o /dev/null http://192.168.77.2:8080/ 2>/dev/null; then fail "portal must not listen on the public address"; fi
    echo "   not reachable on the server's public address (good)"

    echo "== server: vpnit peer remove alice"
    srv peer remove alice --config "$WORK/b.conf" | tee "$WORK/rm.out"
    grep -q "no restart needed" "$WORK/rm.out" || fail "peer was not removed live"
    if ping -c 2 -W 1 10.99.0.1 >/dev/null 2>&1; then fail "alice can still reach the server after removal"; fi
    echo "   alice is cut off"
    srv peer list --all --config "$WORK/b.conf" | tee "$WORK/all.out" | sed -n '/History/,$p'
    grep -Eq '^alice .*Z +20[0-9]{2}-.*Z' "$WORK/all.out" || fail "history should show alice as removed"
    ;;

  *) echo "unknown mode: $MODE"; exit 2 ;;
esac

echo "PASS ($MODE)"
