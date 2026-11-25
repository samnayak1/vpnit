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

`up` creates the TUN interface, sets its address and MTU, and runs until killed. It needs root or `CAP_NET_ADMIN`.
For now it only adds the subnet route from `Address`. Full-tunnel routing, NAT and the firewall are later milestones.

## Test

```sh
mvn test                              # unit + engine tests (two devices over localhost UDP, fake TUN, fake clock)
scripts/netns-test.sh encrypted       # real end-to-end test in two network namespaces, no sudo needed
scripts/netns-test.sh plain           # the same with the unencrypted debug tunnel
```

The namespace test sniffs the "wire" between the namespaces and checks that the ping payload is visible in
plain mode and **not** visible in encrypted mode.

## Layout

```
src/main/java/vpnit/
  Main.java, Config.java, Log.java   CLI, WireGuard-style config parser, logging
  sys/      LibC (FFM + errno), TunDevice, NetConfig (`ip` commands), PacketDevice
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
- [ ] M4: multi-peer server testing, status command
- [ ] M5: OS integration: AllowedIPs routes, full tunnel (fwmark / policy routing), server NAT + MSS clamping scripts
- [ ] M6: GraalVM native image
- [ ] M7: EC2 deployment (systemd unit, nftables, security group checklist)

Known gaps: no cookie/DoS-mitigation messages (handshake inits cost a DH computation each), and
IPv6 inside the tunnel is parsed but untested.
