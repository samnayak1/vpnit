# Deploying vpnit on AWS Lightsail (Amazon Linux 2023, x86_64)

This sets up a Lightsail instance as a vpnit server, and a Linux or WSL2 machine as a client whose traffic leaves
the internet from the server's static IP. You click through the Lightsail console once (sections 1 to 3); everything
on the server is then done by `scripts/deploy.sh`, run on your own machine over SSH.

| Placeholder | Meaning | Example |
|---|---|---|
| `SERVER` | the instance's static IP (section 2) | `203.0.113.7` |
| `MYIP` | your own public IP, for SSH access (`curl -4 https://ifconfig.me` with the VPN off) | `198.51.100.23` |
| `<domain>` | a domain you own (only for section 8) | `example.com` |

---

## 1. Create the instance (Lightsail console)

**Create instance**:

| Setting | Value |
|---|---|
| Region / zone | where you want your traffic to appear from |
| Platform / blueprint | Linux/Unix → **OS Only** → **Amazon Linux 2023** |
| SSH key pair | download the region's default key, or create one and download its `.pem` |
| Network type | **Dual-stack** (not "IPv6-only": many networks you connect from have no IPv6) |
| Plan | the **$5** dual-stack plan (512 MB RAM, 2 vCPU, 20 GB SSD) |
| Name | e.g. `vpnit` |

512 MB is plenty for vpnit (about 30 MB). `deploy.sh setup` adds a swap file so the package manager fits too.

## 2. Attach a static IP

**Networking → Create static IP**, attach it to the instance. This is `SERVER`: clients connect to it, and websites
see it as your address once the full tunnel is on.

It's free while attached to a running instance and **billed when it isn't**, so release it when you delete the instance.

## 3. Lightsail firewall

Instance → **Networking** tab → **Firewall rules**. Make it exactly:

| Application | Protocol | Port | Allowed inbound traffic |
|---|---|---|---|
| SSH | TCP | 22 | **Restrict to IP address**: `MYIP`, and keep **Lightsail browser SSH** ticked |
| Custom | **UDP** | **51820** | Any IPv4 address |

- **Delete the HTTP (80) rule** Lightsail adds by default, and any IPv6 rules other than UDP 51820.
- **Keep "Lightsail browser SSH" ticked.** The console's **Connect using SSH** button is your way back in if anything
  goes wrong, and it works even when your own IP changes.
- **Don't open 8080.** The admin portal is reached through the VPN, never from the internet.
- The sign-up site (section 8) adds TCP 80 and 443. Without it, don't open them.

If your home IP changes later, SSH stops working until you update `MYIP` in this rule. The VPN itself isn't affected.

## 4. Set up the server (on your own machine)

```sh
cd ~/tun-tap
scripts/deploy.sh config      # asks for SERVER, the .pem path, the SSH user (ec2-user) and an optional domain
scripts/deploy.sh build       # native binary, checked to run on Amazon Linux 2023 (a few minutes)
scripts/deploy.sh setup
```

- **`config`** saves the answers in `.deploy.env` (not committed) and tests SSH. A key under `/mnt/c` is copied to
  `~/.ssh` and made `chmod 400`, because SSH refuses keys others can read and chmod has no effect on Windows drives.
- **`build`** needs GraalVM (`~/.local/graalvm`). Don't build on the instance: native-image needs about 2 GB of RAM.
- **`setup`** copies the binary, then on the server: adds a 1 GB swap file, installs nftables and vpnit (systemd units,
  user `vpnit`), turns on forwarding and NAT (nftables table `inet vpnit`: SSH, UDP 51820, the portal port only from the
  VPN, masquerading, MSS clamping), writes `/etc/vpnit/server.conf` with a new key, and starts `vpnit@server`. It's safe to
  run again: an existing `server.conf` and client database are kept.

What ends up on the server:
- `/etc/vpnit/server.conf`: the server's private key (root:vpnit, 0640). If it leaks, delete the file, run `setup`
  again and give every client a new invite.
- `/var/lib/vpnit/server.db`: the clients (SQLite).
- `vpnit@server` runs as the unprivileged user `vpnit` with only the `CAP_NET_ADMIN` capability.

If you ever lock yourself out of SSH: **Connect using SSH** in the console, then `sudo nft delete table inet vpnit`.

## 5. Add a client

```sh
scripts/deploy.sh add laptop
```

This picks the next free address (`10.99.0.2`, then `.3`, ...), applies it to the running server without a restart,
and prints an **invite code** (`vpnit1:...`). The invite contains the client's private key: send it privately, once.

| Task | Command |
|---|---|
| List clients, last handshake, traffic | `scripts/deploy.sh list` (`list --all` includes removed ones) |
| Remove a client (cut off immediately) | `scripts/deploy.sh remove <name>` |
| Client keeps its own key | "Generate my key" in `vpnit ui`, then `scripts/deploy.sh add <name> --pubkey <KEY>` |
| Tunnel status / logs | `scripts/deploy.sh status`, `scripts/deploy.sh logs` |

## 6. Connect the client (Linux or WSL2)

```sh
cd ~/tun-tap
sudo target/vpnit-native ui
```

Open the printed `http://localhost:7777/#t=...` link. Paste the invite, choose **Only the VPN network**, **Save**, **Connect**.
When the page shows a recent handshake:

```sh
ping 10.99.0.1                     # the server's VPN address
```

Then switch to **All my traffic**, connect again, and check:

```sh
curl -4 https://ifconfig.me ; echo    # must print SERVER: your traffic leaves from the server
ip route get 1.1.1.1                  # must say "dev vpnit0 table 51820"
sudo target/vpnit-native status       # "latest handshake: N seconds ago", counters growing
```

**DNS:** send lookups through the tunnel too, or they can leak to (or be blocked by) your local network:

```sh
sudo resolvectl dns vpnit0 1.1.1.1 && sudo resolvectl domain vpnit0 '~.'
```

Without `resolvectl`, put `nameserver 1.1.1.1` in `/etc/resolv.conf`.

Without a browser: `sudo target/vpnit-native join '<invite>' --full`, then `sudo target/vpnit-native up /etc/vpnit/client.conf`.

### WSL2: only WSL's traffic is tunnelled

A vpnit client in WSL2 tunnels **WSL's own traffic, not Windows'**. A browser on Windows still uses your home connection.
To browse through the VPN, run the browser inside WSL (WSL2 shows it as a normal window):

```sh
cd /tmp
wget https://dl.google.com/linux/direct/google-chrome-stable_current_amd64.deb
sudo apt install -y ./google-chrome-stable_current_amd64.deb
google-chrome https://ifconfig.me &       # should show SERVER
```

WSL2 sits behind Windows' NAT. That's fine: the client's `PersistentKeepalive = 25` keeps the mapping open.

## 7. Admin portal (optional)

With the VPN connected:

```sh
scripts/deploy.sh ssh
sudo vpnit portal --allow <your-client-name>
```

It listens on `http://10.99.0.1:8080`, reachable only through the VPN, and prints a link with a one-time token. Open
that link in a browser on a connected client (in WSL2: the Chrome inside WSL). It lists clients and adds new ones,
showing each invite once. `--allow` limits it to your own client; the token changes on every start. Stop it with Ctrl+C.

## 8. Sign-up site with your own domain (optional)

People sign up on a web page, you approve them, and they add up to 3 devices themselves. Nobody needs SSH, and
private keys never leave the devices.

```
join-vpnit.<domain>  ──HTTPS──▶  Caddy (:443)  ──▶  vpnit web (127.0.0.1:3000)  ──▶  peer database + running tunnel
                                                         │
                                                         └── sign-in / sign-up: Amazon Cognito
vpnit.<domain>       ──UDP 51820──▶  vpnit@server (the VPN itself)
```

### 8.1 DNS

At your DNS provider (Route 53: **Hosted zones** → your domain → **Create record**), add two **A** records, both
pointing at `SERVER`:

| Record name | Type | Value |
|---|---|---|
| `vpnit` | A | `SERVER` |
| `join-vpnit` | A | `SERVER` |

### 8.2 Lightsail firewall

Add **HTTP, TCP 80, Any IPv4** and **HTTPS, TCP 443, Any IPv4** to the rules from section 3. Caddy needs port 80 to
get its certificate and to redirect to HTTPS.

### 8.3 Create the Cognito user pool (AWS console)

1. Open **Amazon Cognito** in the region you want and click **Create user pool**. The console asks about your application:
   - **Application type**: **Traditional web application**. Name it e.g. `vpnit-join`.
   - **Options for sign-in identifiers**: **Email**.
   - **Self-registration**: **enabled**, so people can create accounts.
   - **Required attributes for sign-up**: **email**.
   - **Return URL**: `https://join-vpnit.<domain>/callback`
   - Click **Create user directory**.
2. Open the new user pool. The **Overview** shows the **User pool ID** (e.g. `us-east-1_AbCdEf123`).
3. **Applications → App clients** → your client: the **Client ID**, and **Show client secret** for the **Client secret**.
   If it shows no secret, you picked another type: create a new app client of type **Traditional web application**.
4. On the same app client, open the **Login pages** tab and click **Edit**. Make sure it has:
   - **Allowed callback URLs**: `https://join-vpnit.<domain>/callback`
   - **Allowed sign-out URLs**: `https://join-vpnit.<domain>/`
   - **OAuth 2.0 grant types**: **Authorization code grant**
   - **OpenID Connect scopes**: **OpenID** and **Email** (others can stay or go)
5. **Branding → Domain**: the console already created a Cognito domain such as
   `https://<prefix>.auth.<region>.amazoncognito.com`. If there is none, create one with a prefix of your choice.
6. **User management → Groups → Create group**: name it **`vpn-users`**. Only members of this group can add devices.

Cost: Cognito's free tier covers far more users than a personal VPN will have (check the Cognito pricing page).

### 8.4 Start the site

```sh
scripts/deploy.sh update --build    # if the server's vpnit predates the sign-up site
scripts/deploy.sh web
```

It checks that both DNS names point at `SERVER`, asks for the user pool ID, client ID and client secret (the secret is
not shown and only stored on the server, in `/etc/vpnit/web.conf`, root:vpnit 0640), checks vpnit can talk to the user
pool, opens 80/443 in the server firewall, switches invites to `vpnit.<domain>` (existing clients keep working),
installs Caddy (checksum verified; it gets the HTTPS certificate itself) and starts `vpnit-web` and `caddy`.

Open `https://join-vpnit.<domain>`: you should see the home page (**A small, private VPN**) with a padlock.
Opening `vpnit.<domain>` in a browser redirects there too; VPN clients keep using that name on UDP 51820.

### 8.5 Using it

**A new user** opens `https://join-vpnit.<domain>`, clicks **Sign in or create an account**, signs up on the Cognito
page, confirms their email, and sees **Waiting for approval**.

**You approve them:**

```sh
scripts/deploy.sh approve <their-email>
```

This needs the `aws` CLI configured on your machine. Without it: Cognito console → your user pool → **Users** → the user
→ **Add user to group** → `vpn-users`.

**The user adds a device:**
1. Signs out and in again (group membership is read at sign-in).
2. On the device, runs `sudo vpnit ui`, clicks **Generate my key**, and copies the key.
3. On the site: enters a device name (e.g. `laptop`) and pastes the key. The site shows an invite.
4. Back in `vpnit ui`: pastes the invite, picks what goes through the VPN, **Save**, **Connect**.

Devices are named `<email name>-<device>`, e.g. `alice-laptop`, and show up in `scripts/deploy.sh list` (OWNER column)
and the admin portal (**Added by**). Users can remove their own devices on the site, then add others, up to 3.

**Revoking someone:**

```sh
scripts/deploy.sh revoke <their-email>    # cuts off all their devices and removes them from vpn-users
```

A session lasts up to 8 hours, and restarting `vpnit-web` signs everyone out.

| Problem | Fix |
|---|---|
| `redirect_mismatch` on the Cognito page | The callback URL (8.3 step 4) must be exactly `https://join-vpnit.<domain>/callback` |
| "Sign-in couldn't be verified" | `scripts/deploy.sh logs web`: wrong client secret (run `web` again), or the server clock is off |
| Approved but still "Waiting for approval" | Sign out and sign in again |
| Site doesn't load / no certificate | Ports 80 and 443 in the Lightsail firewall (8.2); `scripts/deploy.sh logs caddy` |
| "can't use the identity provider" | Wrong user pool ID, or the pool has no domain (8.3 step 5) |

## 9. Updating vpnit

```sh
scripts/deploy.sh update --build
```

Rebuilds, copies, reinstalls and restarts whatever is running (tunnel, sign-up site, Caddy). Clients reconnect on
their own: within about 15 seconds of sending traffic (an idle client at its next 2-minute rekey).

## 10. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `Permission denied (publickey)` | Wrong user (`ec2-user` on Amazon Linux) or wrong key for this instance's region: `scripts/deploy.sh config` |
| SSH times out | `MYIP` in the Lightsail SSH rule is out of date; update it, or use browser SSH |
| Service won't start | `scripts/deploy.sh logs` |
| No handshake ("Connecting…", `never` in status) | Lightsail firewall has no UDP 51820 rule (section 3); wrong `PublicEndpoint` in `/etc/vpnit/server.conf` (re-create the invite after fixing it) |
| Handshake OK, `ping 10.99.0.1` works, no internet | On the server: `sysctl net.ipv4.ip_forward` must be 1 and `sudo nft list table inet vpnit` must show the masquerade rule; `scripts/deploy.sh setup` again |
| `ifconfig.me` shows your home IP | The client is on "Only the VPN network": choose **All my traffic** and connect again |
| Websites work in WSL but not in the Windows browser | Expected: WSL2 only tunnels WSL. Use a browser inside WSL (section 6) |
| Small pages load, big downloads hang | MTU: add `MTU = 1380` to `[Interface]` on both server and client |
| Stops working after a few idle minutes | The client config needs `PersistentKeepalive = 25` (invites include it) |
| Client machine has no network after vpnit was killed | `sudo ip rule del pref 32760; sudo ip rule del pref 32761; sudo ip rule del pref 32762` |

## 11. Tear down

In the Lightsail console: **delete the instance**, and under **Networking** **release the static IP**, or it keeps billing.
