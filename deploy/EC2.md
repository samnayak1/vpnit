# Deploying vpnit on AWS Lightsail (Amazon Linux 2023, x86_64)

This sets up a Lightsail instance as a vpnit server, and a Linux or WSL2 machine as a client whose traffic leaves
the internet from the server's static IP.

**Shortcut:** after creating the instance, static IP and firewall by hand (sections 2 to 4), `scripts/deploy.sh` runs
the rest from your own machine over SSH:

```sh
scripts/deploy.sh config        # once: static IP, key path, optional domain (saved in .deploy.env, not committed)
scripts/deploy.sh build         # section 1
scripts/deploy.sh setup         # sections 6 to 10: swap, nftables, install, firewall/NAT, server.conf, start
scripts/deploy.sh add laptop    # section 11: prints the invite
scripts/deploy.sh update --build    # section 15: rebuild, copy, restart
scripts/deploy.sh web           # section 14, after DNS and the Cognito user pool exist
scripts/deploy.sh approve <email> / revoke <email> / list / status / logs web / ssh
```

`scripts/deploy.sh help` lists everything. The sections below explain what each step does, for doing it by hand.

**Placeholders** used below. Set the first three once in each terminal you use, and the commands then work as written:

| Placeholder | Meaning | Example |
|---|---|---|
| `SERVER` | the instance's static IP (section 3) | `203.0.113.7` |
| `KEY` | your Lightsail SSH private key (`.pem`) on the client machine | `~/lightsail-key.pem` |
| `MYIP` | your own public IP, for SSH access | `198.51.100.23` |
| `<wan-iface>` | the server's internet interface, from `ip route show default` | usually `ens5` |
| `<name>` | a client's name in vpnit | `laptop` |

```sh
SERVER=<static-ip>
KEY=~/<your-key>.pem
MYIP=$(curl -4 -s https://ifconfig.me)      # run this with the VPN off
```

---

## 1. Build the binary (on your own machine)

```sh
cd ~/tun-tap
JAVA_HOME=~/.local/graalvm mvn -Pnative package      # -> target/vpnit-native (~22 MB)
target/vpnit-native selftest                         # must print "selftest OK"
file target/vpnit-native                             # must say x86-64
objdump -T target/vpnit-native | grep -oE 'GLIBC_[0-9.]+' | sort -uV | tail -1   # must be GLIBC_2.34 or lower
```

Amazon Linux 2023 has glibc 2.34. A binary built on Ubuntu 24.04 needs exactly that, so it runs. Re-check that line
after upgrading GraalVM or your build machine. Don't build on the instance: native-image needs about 2 GB of RAM.

## 2. Create the instance (Lightsail console)

**Create instance**:

| Setting | Value |
|---|---|
| Region / zone | where you want your traffic to appear from |
| Platform / blueprint | Linux/Unix → **OS Only** → **Amazon Linux 2023** |
| SSH key pair | download the region's default key, or create one and download its `.pem` |
| Network type | **Dual-stack** (not "IPv6-only": many networks you connect from have no IPv6) |
| Plan | the **$5** dual-stack plan (512 MB RAM, 2 vCPU, 20 GB SSD) |
| Name | e.g. `vpnit` |

512 MB is plenty for vpnit (about 30 MB), but not for `dnf` without a swap file (section 6).

**Store the key safely.** SSH refuses a key that others can read (`UNPROTECTED PRIVATE KEY FILE` / `bad permissions`):

```sh
mv ~/Downloads/<your-key>.pem ~/       # in WSL: keep it on the Linux side (~), not under /mnt/c, where chmod has no effect
chmod 400 $KEY
```

## 3. Attach a static IP

**Networking → Create static IP**, attach it to the instance. This is `SERVER`: clients connect to it, and websites
see it as your address once the full tunnel is on.

It's free while attached to a running instance and **billed when it isn't**, so release it when you delete the instance.

## 4. Lightsail firewall

Instance → **Networking** tab → **Firewall rules**. Make it exactly:

| Application | Protocol | Port | Allowed inbound traffic |
|---|---|---|---|
| SSH | TCP | 22 | **Restrict to IP address**: `MYIP`, and keep **Lightsail browser SSH** ticked |
| Custom | **UDP** | **51820** | Any IPv4 address |

- **Delete the HTTP (80) rule** Lightsail adds by default, and any IPv6 rules other than UDP 51820.
- **Keep "Lightsail browser SSH" ticked.** The console's **Connect using SSH** button is your way back in if anything
  goes wrong, and it works even when your own IP changes.
- **Don't open 8080.** The admin portal is reached through the VPN, never from the internet.
- The sign-up site (section 14) adds TCP 80 and 443 later. Without it, don't open them.

If your home IP changes later, SSH stops working until you update `MYIP` in this rule. The VPN itself isn't affected.

## 5. First login

```sh
ssh -i $KEY ec2-user@$SERVER
```

On Amazon Linux the user is **`ec2-user`** (not `ubuntu`). Answer `yes` to the host-key question the first time. Then check:

```sh
cat /etc/os-release | head -2      # NAME="Amazon Linux", VERSION="2023"
uname -m                           # x86_64
```

## 6. Add a swap file (before using dnf)

On 512 MB, `dnf` runs out of memory while loading package lists and the kernel kills it (it just prints `Killed`).
A swap file fixes that. On the server:

```sh
sudo fallocate -l 1G /swapfile             # or: sudo dd if=/dev/zero of=/swapfile bs=1M count=1024
sudo chmod 600 /swapfile
sudo mkswap /swapfile
sudo swapon /swapfile
echo '/swapfile none swap defaults 0 0' | sudo tee -a /etc/fstab
free -m                                    # "Swap:" should show ~1023
```

Keep it: vpnit doesn't need it, but updates do.

## 7. Copy the files (on your own machine)

```sh
cd ~/tun-tap
ssh -i $KEY ec2-user@$SERVER 'mkdir -p ~/vpnit/target'
scp -i $KEY target/vpnit-native ec2-user@$SERVER:~/vpnit/target/
scp -i $KEY -r deploy scripts ec2-user@$SERVER:~/vpnit/
```

## 8. Install (on the server)

```sh
cd ~/vpnit
sudo dnf install -y nftables
command -v nft                     # must print /usr/sbin/nft (the firewall service expects that path)
sudo scripts/install.sh            # binary -> /usr/local/bin/vpnit, systemd units, system user "vpnit"
```

If `sudo vpnit ...` ever says `command not found`, your sudo doesn't search `/usr/local/bin`: use
`sudo /usr/local/bin/vpnit ...` instead.

## 9. Firewall, forwarding and NAT (on the server)

```sh
ip route show default              # the word after "dev" is <wan-iface>, e.g. ens5
sudo scripts/server-setup.sh --wan <wan-iface> --tun vpnit0 --dry-run     # read what it will do
sudo scripts/server-setup.sh --wan <wan-iface> --tun vpnit0
sudo systemctl enable vpnit-firewall                                      # reload the rules at every boot
```

This turns on IP forwarding, turns off ICMP redirects, and loads an nftables table `inet vpnit` with:
- an input firewall: SSH, UDP 51820, and the portal port (8080) **only from the VPN interface**
- forwarding for VPN clients
- masquerading NAT, so client traffic leaves as `SERVER`
- TCP MSS clamping

**Don't pass `--ssh-from` on Lightsail.** It would drop Lightsail browser SSH, which comes from AWS addresses.
SSH is already restricted by the Lightsail firewall in section 4, which knows about browser SSH.

**Before closing your session**, open a second terminal and check you can still log in:
`ssh -i $KEY ec2-user@$SERVER`. If you're locked out, use **Connect using SSH** in the console and run
`sudo nft delete table inet vpnit`.

## 10. Server config and service (on the server)

```sh
sudo tee /etc/vpnit/server.conf >/dev/null <<EOF
[Interface]
PrivateKey = $(vpnit genkey)
Address = 10.99.0.1/24
ListenPort = 51820
Name = vpnit0
PublicEndpoint = <static-ip>:51820
EOF
sudo sed -i "s/<static-ip>/$(curl -4 -s https://ifconfig.me)/" /etc/vpnit/server.conf   # fill in the static IP
sudo chgrp vpnit /etc/vpnit/server.conf && sudo chmod 0640 /etc/vpnit/server.conf
grep PublicEndpoint /etc/vpnit/server.conf    # must show SERVER:51820

sudo systemctl enable --now vpnit@server
sudo vpnit status                             # interface vpnit0, listening port 51820
```

- **`PrivateKey`** is the server's identity. It never leaves this file (root:vpnit, 0640). If it leaks, generate a new one
  and give every client a new invite.
- **Clients** are stored in SQLite, `/var/lib/vpnit/server.db`, created on the first `peer add`. `server.conf` has no
  `[Peer]` sections.
- The service runs as the unprivileged user `vpnit`, with only the `CAP_NET_ADMIN` capability.

## 11. Add a client (on the server)

```sh
sudo vpnit peer add <name>
```

This picks the next free address (`10.99.0.2`, then `.3`, ...), saves the client, applies it to the running server
without a restart, and prints an **invite code** (`vpnit1:...`). The invite contains the client's private key, so
copy it from your SSH window and send it privately, once.

| Task | Command |
|---|---|
| List clients, last handshake, traffic | `sudo vpnit peer list` |
| History, including removed clients | `sudo vpnit peer list --all` |
| Remove a client (cut off immediately) | `sudo vpnit peer remove <name>` |
| Client keeps its own key | client: "Generate my key" in `vpnit ui`; server: `sudo vpnit peer add <name> --pubkey <KEY>` |
| Web admin page | `sudo vpnit portal --allow <your-client-name>` (section 13) |

## 12. Connect the client (on your own machine: Linux or WSL2)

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

## 13. Admin portal (optional)

On the server, with the VPN up:

```sh
sudo vpnit portal --allow <your-client-name>
```

It listens on `http://10.99.0.1:8080`, reachable only through the VPN, and prints a link with a one-time token. Open
that link in a browser on a connected client (in WSL2: the Chrome inside WSL). It lists clients and adds new ones,
showing each invite once. `--allow` limits it to your own client; the token changes on every start. Stop it with Ctrl+C.

## 14. Sign-up site with your own domain (optional)

People sign up on a web page, you approve them, and they add up to 3 devices themselves. Nobody needs SSH, and
private keys never leave the devices.

```
join-vpnit.<domain>  ──HTTPS──▶  Caddy (:443)  ──▶  vpnit web (127.0.0.1:3000)  ──▶  peer database + running tunnel
                                                         │
                                                         └── sign-in / sign-up: Amazon Cognito
vpnit.<domain>       ──UDP 51820──▶  vpnit@server (the VPN itself)
```

More placeholders for this section:

| Placeholder | Meaning | Example |
|---|---|---|
| `<domain>` | a domain you own | `example.com` |
| `<region>` | the AWS region for Cognito | `us-east-1` |
| `<pool-id>` | the Cognito user pool id | `us-east-1_AbCdEf123` |

### 14.1 DNS

At your DNS provider (Route 53: **Hosted zones** → your domain → **Create record**), add two **A** records, both
pointing at `SERVER`:

| Record name | Type | Value |
|---|---|---|
| `vpnit` | A | `SERVER` |
| `join-vpnit` | A | `SERVER` |

Check from your machine: `dig +short join-vpnit.<domain>` and `dig +short vpnit.<domain>` both print `SERVER`.

Then let invites use the name instead of the IP. On the server:

```sh
sudo sed -i 's/^PublicEndpoint = .*/PublicEndpoint = vpnit.<domain>:51820/' /etc/vpnit/server.conf
sudo systemctl restart vpnit@server
```

Existing clients keep working with the IP they already have.

### 14.2 Open ports 80 and 443

- **Lightsail firewall** (section 4): add **HTTP, TCP 80, Any IPv4** and **HTTPS, TCP 443, Any IPv4**. Caddy needs
  port 80 to get its certificate and to redirect to HTTPS.
- **Server firewall**: re-run the setup with the two ports added, with the same `--wan` as in section 9:

```sh
cd ~/vpnit
sudo scripts/server-setup.sh --wan <wan-iface> --tun vpnit0 --allow-tcp 80,443
```

### 14.3 Create the Cognito user pool (AWS console)

1. Open **Amazon Cognito** in `<region>` and click **Create user pool**. The console asks about your application:
   - **Application type**: **Traditional web application**. Name it e.g. `vpnit-join`.
   - **Options for sign-in identifiers**: **Email**.
   - **Self-registration**: **enabled**, so people can create accounts.
   - **Required attributes for sign-up**: **email**.
   - **Return URL**: `https://join-vpnit.<domain>/callback`
   - Click **Create user directory**.
2. Open the new user pool. The **Overview** shows the **User pool ID** (`<pool-id>`). Note it.
3. **Applications → App clients** → your client. Note the **Client ID**, and click **Show client secret** to see the
   **Client secret**. A "Traditional web application" client has a secret; if yours shows none, you picked another type:
   create a new app client of type **Traditional web application**.
4. On the same app client, open the **Login pages** tab and click **Edit**. Make sure it has:
   - **Allowed callback URLs**: `https://join-vpnit.<domain>/callback`
   - **Allowed sign-out URLs**: `https://join-vpnit.<domain>/`
   - **OAuth 2.0 grant types**: **Authorization code grant**
   - **OpenID Connect scopes**: **OpenID** and **Email** (others can stay or go)
5. **Branding → Domain**: the console already created a Cognito domain such as
   `https://<prefix>.auth.<region>.amazoncognito.com`. If there is none, create one with a prefix of your choice.
   This is where the sign-in page lives; vpnit finds it by itself.
6. **User management → Groups → Create group**: name it **`vpn-users`**. Only members of this group can add devices.

Cost: Cognito's free tier covers far more users than a personal VPN will have (check the Cognito pricing page).

### 14.4 Configure and start the site (on the server)

Copy the new build to the server first (sections 1, 7 and 8). `install.sh` also installs the units for this section,
and makes the peer database writable by the `vpnit` group, which the site needs.

Check vpnit can talk to your user pool:

```sh
vpnit oidc-check https://cognito-idp.<region>.amazonaws.com/<pool-id>
```

It should print a sign-in page on your `amazoncognito.com` domain and at least one signing key. Then write the config:

```sh
sudo cp /etc/vpnit/web.conf.example /etc/vpnit/web.conf
sudo chgrp vpnit /etc/vpnit/web.conf && sudo chmod 0640 /etc/vpnit/web.conf
sudo nano /etc/vpnit/web.conf
```

Fill in `PublicUrl = https://join-vpnit.<domain>`, `Issuer = https://cognito-idp.<region>.amazonaws.com/<pool-id>`,
`ClientId` and `ClientSecret`. The client secret lives only in this file (root:vpnit, 0640).

```sh
sudo systemctl enable --now vpnit-web
sudo journalctl -u vpnit-web -n 20     # "vpnit web: https://join-vpnit.<domain> (... identity provider OK ...)"
curl -s -H 'Host: join-vpnit.<domain>' http://127.0.0.1:3000/healthz     # ok
```

### 14.5 HTTPS with Caddy (on the server)

Caddy is a web server that gets and renews a free Let's Encrypt certificate by itself. Amazon Linux has no package
for it, so install the official release and check its checksum:

```sh
V=$(curl -fsSL https://api.github.com/repos/caddyserver/caddy/releases/latest | sed -n 's/.*"tag_name": *"v\([^"]*\)".*/\1/p')
echo "Caddy $V"
cd /tmp
curl -fsSLO https://github.com/caddyserver/caddy/releases/download/v$V/caddy_${V}_linux_amd64.tar.gz
curl -fsSLO https://github.com/caddyserver/caddy/releases/download/v$V/caddy_${V}_checksums.txt
sha512sum --ignore-missing -c caddy_${V}_checksums.txt      # must say: OK
tar xzf caddy_${V}_linux_amd64.tar.gz caddy
sudo install -m 0755 caddy /usr/local/bin/caddy
cd ~/vpnit && sudo scripts/install.sh                         # creates the caddy user now that Caddy is installed
```

```sh
sudo install -d -m 0755 /etc/caddy
sudo sed 's/example\.com/<domain>/' /etc/caddy/Caddyfile.example | sudo tee /etc/caddy/Caddyfile
sudo systemctl enable --now caddy
sudo journalctl -u caddy -n 30         # look for "certificate obtained successfully"
```

Open `https://join-vpnit.<domain>` in a browser. You should see **Join the VPN** with a padlock.

### 14.6 Using it

**A new user:**
1. Opens `https://join-vpnit.<domain>`, clicks **Sign in or create an account**, signs up on the Cognito page and
   confirms their email with the code Cognito sends.
2. Sees **Waiting for approval**.

**You approve them.** Cognito console → your user pool → **User management → Users** → the user → **Add user to group**
→ `vpn-users`. Or with the AWS CLI:

```sh
aws cognito-idp admin-add-user-to-group --region <region> --user-pool-id <pool-id> \
    --username <their-email> --group-name vpn-users
```

**The user adds a device:**
1. Signs out and in again (group membership is read at sign-in).
2. On the device, runs `sudo vpnit ui`, clicks **Generate my key**, and copies the key.
3. On the site: enters a device name (e.g. `laptop`) and pastes the key. The site shows an invite.
4. Back in `vpnit ui`: pastes the invite, picks what goes through the VPN, **Save**, **Connect**.

Devices are named `<email name>-<device>`, e.g. `alice-laptop`. They show up in `sudo vpnit peer list` (OWNER column)
and in the admin portal (**Added by**). A user can remove their own devices on the site, then add others, up to 3.

**Revoking someone:**

```sh
sudo vpnit peer remove --owner <their-email>    # cuts off all their devices immediately
```

Also remove them from `vpn-users` (or disable the user in Cognito) so they can't add new devices. A session lasts up to
8 hours, and restarting `vpnit-web` signs everyone out.

| Problem | Fix |
|---|---|
| `redirect_mismatch` on the Cognito page | The callback URL in 14.3 step 4 must be exactly `https://join-vpnit.<domain>/callback` |
| "Sign-in couldn't be verified" | `sudo journalctl -u vpnit-web`: wrong `ClientSecret`, or the server clock is off (`timedatectl`) |
| Approved but still "Waiting for approval" | Sign out and sign in again |
| Caddy: no certificate | DNS doesn't point at `SERVER` yet, or port 80 is closed (14.2) |
| `vpnit-web` fails with "can't use the identity provider" | Wrong `Issuer`: it's `https://cognito-idp.<region>.amazonaws.com/<pool-id>` |
| "Something went wrong" when adding a device | `sudo journalctl -u vpnit-web`; a "readonly database" means `/var/lib/vpnit` isn't group-writable: re-run `sudo scripts/install.sh` |

## 15. Updating vpnit

On your machine: rebuild (section 1) and copy the binary (section 7). Then on the server:

```sh
cd ~/vpnit && sudo scripts/install.sh && sudo systemctl restart vpnit@server
sudo vpnit status
```

Clients reconnect on their own: within about 15 seconds of sending traffic (an idle client at its next 2-minute rekey).

## 16. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `UNPROTECTED PRIVATE KEY FILE`, `bad permissions` | `chmod 400 $KEY`. In WSL, move the key off `/mnt/c` to `~` first |
| `Permission denied (publickey)` with a fine key | Wrong user (`ec2-user` on Amazon Linux) or wrong key for this instance's region |
| SSH times out | `MYIP` in the Lightsail SSH rule is out of date; update it, or use browser SSH |
| `dnf` prints `Killed` | Out of memory: add the swap file (section 6) |
| `nft not found` | `sudo dnf install -y nftables` |
| `sudo: vpnit: command not found` | Use `sudo /usr/local/bin/vpnit ...` |
| Service won't start | `sudo journalctl -u vpnit@server -n 50` |
| No handshake ("Connecting…", `never` in status) | Lightsail firewall has no UDP 51820 rule; `sudo nft list table inet vpnit`; wrong `PublicEndpoint` in `server.conf` (re-create the invite after fixing it) |
| Handshake OK, `ping 10.99.0.1` works, no internet | `--wan` was the wrong interface: re-run `server-setup.sh` with the name from `ip route show default`; check `sysctl net.ipv4.ip_forward` is 1 |
| `ifconfig.me` shows your home IP | The client is on "Only the VPN network": choose **All my traffic** and connect again |
| Websites work in WSL but not in the Windows browser | Expected: WSL2 only tunnels WSL. Use a browser inside WSL (section 12) |
| Small pages load, big downloads hang | MTU: add `MTU = 1380` to `[Interface]` on both server and client |
| Stops working after a few idle minutes | The client config needs `PersistentKeepalive = 25` (invites include it) |
| Client machine has no network after vpnit was killed | `sudo ip rule del pref 32760; sudo ip rule del pref 32761; sudo ip rule del pref 32762` |



## 18. Tear down

```sh
sudo systemctl disable --now vpnit-web caddy 2>/dev/null
sudo systemctl disable --now vpnit@server vpnit-firewall
```

Then in the Lightsail console: **delete the instance**, and under **Networking** **release the static IP**, or it keeps billing.
