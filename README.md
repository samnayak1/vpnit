# vpnit

A small userspace VPN in Java, built to learn how VPNs work.

- **TUN device** through the Foreign Function & Memory API (no JNI)
- **Noise IK handshake** (`Noise_IK_25519_ChaChaPoly_SHA256`, the pattern WireGuard uses) via [noise-java](https://github.com/signalapp/noise-java)
- **ChaCha20-Poly1305** per packet, with an explicit counter nonce and a sliding replay window
- WireGuard-style **cryptokey routing**, session rotation, keepalives and endpoint roaming

It is **not** WireGuard-compatible and has not been audited. Don't rely on it for real security.

## Build

Requires JDK 25 or newer (GraalVM 25 is used for the native image later).

```sh
export JAVA_HOME=~/.local/graalvm
mvn package            # builds target/vpnit.jar and runs the tests
```

## Run

```sh
./vpnit genkey > server.key
./vpnit pubkey < server.key
```

Server config (`server.conf`):

```ini
[Interface]
PrivateKey = <server private key>
Address = 10.99.0.1/24
ListenPort = 51820

[Peer]
PublicKey = <client public key>
AllowedIPs = 10.99.0.2/32
```

Client config (`client.conf`):

```ini
[Interface]
PrivateKey = <client private key>
Address = 10.99.0.2/24

[Peer]
PublicKey = <server public key>
AllowedIPs = 10.99.0.1/32
Endpoint = <server ip>:51820
PersistentKeepalive = 25
```

```sh
sudo ./vpnit up server.conf      # on the server
sudo ./vpnit up client.conf      # on the client
ping 10.99.0.1                   # from the client
```

`up` creates the TUN interface, sets its address and MTU, installs routes for the peers' AllowedIPs, and runs until
killed (Ctrl+C / SIGTERM removes what it added). It needs root or `CAP_NET_ADMIN`.

```sh
sudo ./vpnit status          # like `wg show`: endpoints, latest handshake, traffic per peer
```

### Full tunnel (send all client traffic through the server)

Put `AllowedIPs = 0.0.0.0/0, ::/0` in the client's `[Peer]`. vpnit then sets up policy routing instead of touching
the main routing table:

```
32760: from all ipproto udp sport <vpnit port> lookup main      # vpnit's own encrypted UDP: normal route
32761: from all lookup main suppress_prefixlength 0             # LAN and specific routes still work
32762: from all lookup 51820                                    # everything else: default dev vpnit0
```

DNS is not changed. Point the client at a resolver you trust (e.g. via `resolvectl dns vpnit0 1.1.1.1`).

### Server setup (forwarding, firewall, NAT)

```sh
scripts/server-setup.sh --wan ens5 --dry-run                    # show what it would do
sudo scripts/server-setup.sh --wan ens5 --ssh-from <your-ip>/32
```

This enables IP forwarding, turns off ICMP redirects, and loads an nftables table `inet vpnit` with
an input firewall (SSH and the VPN port only), forwarding for VPN clients, masquerading NAT, and TCP MSS clamping.
It never flushes other tables. It has only been dry-run tested, because `nft` wasn't available on the development machine.

## Test

```sh
mvn test                              # unit + engine tests (two devices over localhost UDP, fake TUN, fake clock)
scripts/netns-test.sh all             # real end-to-end tests in three network namespaces, no sudo needed
```

| Mode        | What it checks                                                                                 |
|-------------|------------------------------------------------------------------------------------------------|
| `plain`     | Unencrypted debug tunnel works, and the ping payload **is** visible on the wire                |
| `encrypted` | Encrypted tunnel works, the payload is **not** visible, near-MTU packets with DF pass          |
| `multi`     | Two clients on one server; client-to-client through the server; `vpnit status`                 |
| `full`      | Full tunnel to an "internet" host behind the server; LAN stays direct; rules removed on exit   |

## Layout

```
src/main/java/vpnit/
  Main.java, Config.java, Log.java   CLI, WireGuard-style config parser, logging
  ControlSocket.java                 Unix socket the daemon answers `vpnit status` on
  sys/      LibC (FFM + errno), TunDevice, NetConfig (`ip` commands), Routing (routes + policy rules), PacketDevice
  crypto/   Keys (X25519), NoiseHandshake (IK initiator/responder)
  proto/    Messages (wire format), Session (AEAD + counters), ReplayWindow, Cidr
  engine/   Device (loops, handshake state machine, timers), Peer, Router, IpPacket, PlainTunnel
```

## Wire protocol

| Message  | Layout                                                                      |
|----------|-----------------------------------------------------------------------------|
| INIT     | `type=1, 0,0,0, sender_idx u32, noise msg 1 (104 B: e, enc(s), enc(timestamp))` |
| RESPONSE | `type=2, 0,0,0, sender_idx u32, receiver_idx u32, noise msg 2 (48 B: e, enc(empty))` |
| DATA     | `type=3, 0,0,0, receiver_idx u32, counter u64, ChaCha20-Poly1305(packet) + 16 B tag` |

An empty DATA message is a keepalive. The overhead per packet is 32 bytes plus outer IP/UDP, so MTU 1420 fits a 1500 link.

## Milestones

- [x] M1: FFM/TUN layer, plaintext tunnel, rootless namespace test
- [x] M2: keys, Noise IK, wire format, sessions, replay window
- [x] M3: config, peers, cryptokey routing, handshake/rekey/expiry timers, keepalives, roaming
- [x] M4: multi-peer server, roaming test, `vpnit status` over a Unix control socket
- [x] M5: AllowedIPs routes, full tunnel via policy routing, server forwarding/NAT/firewall/MSS-clamping script
- [ ] M6: GraalVM native image
- [ ] M7: EC2 deployment (systemd unit, nftables, security group checklist)

Known gaps: no cookie/DoS-mitigation messages (handshake inits cost a DH computation each), and
IPv6 inside the tunnel is parsed but untested.
