# vpnit

A small userspace VPN for Linux, written in Java to learn how VPNs work. It creates a TUN interface through the
Foreign Function & Memory API, authenticates peers with a Noise IK handshake, and sends traffic encrypted with
ChaCha20-Poly1305 over UDP.

## In action

The client's web page (`vpnit ui`), connected with all traffic going through the server:

![vpnit ui, connected](docs/ui.png)

A browser on the client loading a website through the tunnel, served as if from the server's address
(the page's video and creator details are blurred):

![Browsing through vpnit](docs/tiktok-through-vpnit.png)

## Setup

### 1. Build

Needs JDK 25+ (GraalVM 25 for the native binary).

```sh
export JAVA_HOME=~/.local/graalvm
mvn package                  # target/vpnit.jar, run it with ./vpnit
mvn -Pnative package         # optional: target/vpnit-native (single binary, ~30 MB RAM)
```

### 2. Server

Create `/etc/vpnit/server.conf`:

```ini
[Interface]
PrivateKey = <output of: ./vpnit genkey>
Address = 10.99.0.1/24
ListenPort = 51820
PublicEndpoint = <server's public IP>:51820
```

Start it and add a client:

```sh
sudo ./vpnit up /etc/vpnit/server.conf
sudo ./vpnit peer add laptop          # prints an invite code; send it to the client privately
```

`sudo ./vpnit peer list` shows the clients, and `sudo ./vpnit peer remove laptop` removes one. Clients are kept in a
SQLite database, `/var/lib/vpnit/server.db` (named after the config file), not in `server.conf`.

### 3. Client

```sh
sudo ./vpnit ui                        # open the printed http://localhost:7777/#t=... link
```

Paste the invite code, choose what goes through the VPN, then click **Save** and **Connect**.

Without a browser: `sudo ./vpnit join '<invite>'`, then `sudo ./vpnit up /etc/vpnit/client.conf`.

For running the server on AWS (firewall, NAT, systemd service), see [deploy/EC2.md](deploy/EC2.md).
It also covers an optional sign-up site (`vpnit web`): people sign in with Amazon Cognito, you approve them, and they
add their own devices.

## Web pages

The three pages (`vpnit ui`, `vpnit portal` and the sign-up site) are built with
[Polymorph](https://github.com/metamorph-labs/polymorph) (MIT), a design system of `poly-*` custom elements. Its files are
bundled in `src/main/resources/vpnit/polymorph/` and served by each page's own server, so the pages load nothing from
other sites and their Content-Security-Policy allows no inline script or style. To move to another Polymorph release:
`scripts/polymorph-update.sh <version>` (needs Node).
