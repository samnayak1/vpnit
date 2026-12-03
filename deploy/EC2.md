# Deploying vpnit on EC2

This sets up one EC2 instance as a vpnit server and your laptop as a full-tunnel client:
all of the laptop's traffic leaves through the instance's Elastic IP.



## 0. Build the native binary (on your machine)

```sh
JAVA_HOME=~/.local/graalvm mvn -Pnative package      # -> target/vpnit-native, ~16 MB
target/vpnit-native selftest
objdump -T target/vpnit-native | grep -oE 'GLIBC_[0-9.]+' | sort -uV | tail -1
```

The binary links against glibc dynamically and needs a glibc at least as new as the last line above. Built on
Ubuntu 24.04 it printed `GLIBC_2.34`, so it runs on Ubuntu 22.04+, Debian 12+ and Amazon Linux 2023 (glibc 2.34).
Re-check after upgrading GraalVM or the build machine. This guide uses Ubuntu 24.04 commands (`apt`).

**CPU architecture must match.** A binary built on x86_64 runs on `t3`/`t3a` instances, not on Graviton (`t4g`).
For Graviton, build on an arm64 machine. native-image needs ~2 GB of RAM, more than a t4g.micro has.

## 1. Launch the instance (AWS console)

Cheaper alternative: a **Lightsail** instance (~$5/month with the static IP and data included). See
[section 8](#8-cheaper-alternative-lightsail), then continue from step 2.

| Setting           | Value                                                                    |
|-------------------|--------------------------------------------------------------------------|
| AMI               | Ubuntu Server 24.04 LTS, x86_64                                           |
| Type              | `t3.micro` (vpnit uses ~30 MB; the instance has 1 GB)                     |
| Key pair          | yours, for SSH                                                           |
| Security group    | inbound **UDP 51820 from 0.0.0.0/0** (and `::/0` if you use IPv6); inbound **TCP 22 from your IP only** |
| Elastic IP        | allocate one and associate it, so the endpoint never changes             |
| Source/dest check | leave **enabled**: the server NATs, so its outgoing packets carry its own IP |

The security group is a firewall in front of the instance; nftables (step 3) is a second one on it. Traffic must
pass both.

## 2. Copy the files

```sh
EIP=<your Elastic IP>
ssh ubuntu@$EIP 'mkdir -p ~/vpnit/target'
scp target/vpnit-native ubuntu@$EIP:~/vpnit/target/
scp -r deploy scripts ubuntu@$EIP:~/vpnit/
```

## 3. Install and configure the server (on the instance)

```sh
cd ~/vpnit
sudo apt-get update && sudo apt-get install -y nftables
sudo scripts/install.sh                                   # binary, systemd units, user "vpnit"

ip route show default                                     # note the interface after "dev" (usually ens5)
sudo scripts/server-setup.sh --wan ens5 --tun vpnit0 --ssh-from <your-ip>/32 --dry-run   # read it first
sudo scripts/server-setup.sh --wan ens5 --tun vpnit0 --ssh-from <your-ip>/32
sudo systemctl enable vpnit-firewall                      # reload the firewall at boot
```

**Open a second SSH session now and check it works** before closing the first one. If you get locked out, use
EC2 Instance Connect / Serial Console, or temporarily detach the instance's security group SSH rule and fix it.

Create the server config. It starts with no peers: you add clients with `vpnit peer add` afterwards.

```sh
sudo tee /etc/vpnit/server.conf >/dev/null <<EOF
[Interface]
PrivateKey = $(vpnit genkey)
Address = 10.99.0.1/24
ListenPort = 51820
Name = vpnit0
PublicEndpoint = <Elastic IP>:51820
EOF
sudo chgrp vpnit /etc/vpnit/server.conf && sudo chmod 0640 /etc/vpnit/server.conf
sudo systemctl enable --now vpnit@server
sudo vpnit status
```

Add your laptop as a client:

```sh
sudo vpnit peer add laptop
```

This picks the next free address (10.99.0.2), saves the peer in the SQLite database `/var/lib/vpnit/server.db`
(created on the first `peer add`; `server.conf` itself never gets `[Peer]` sections), applies it to the running server
without a restart, and prints an **invite code** (`vpnit1:...`). The invite contains the laptop's new private key,
so copy it to the laptop privately: over your SSH session, not a chat channel. `sudo vpnit peer list` shows all
clients and their last handshake. `sudo vpnit peer remove laptop` cuts one off immediately.

## 4. Connect the client (laptop)

```sh
sudo target/vpnit-native ui          # or: sudo ./vpnit ui
```

Open the printed `http://localhost:7777/#t=...` link. In WSL2, the Windows browser can open it directly. Paste
the invite, pick **Only the VPN network** for a first test, **Save**, then **Connect**. The page should show a
recent handshake. Switch to **All my traffic** once that works.

Without a browser:

```sh
sudo target/vpnit-native join '<invite>'          # add --full for all traffic
sudo target/vpnit-native up /etc/vpnit/client.conf
```

Check it in another terminal:

```sh
ping 10.99.0.1                       # the server's tunnel address
curl -4 https://ifconfig.me          # with "All my traffic": should print the Elastic IP
```

DNS isn't changed by vpnit. With a full tunnel your DNS queries go through the tunnel to whatever resolver you
already use. To pick one explicitly: `sudo resolvectl dns vpnit0 1.1.1.1 && sudo resolvectl domain vpnit0 '~.'`

**WSL2 note:** a client in WSL2 only tunnels WSL's own traffic, not Windows'. WSL2 sits behind Windows' NAT,
which is fine: `PersistentKeepalive` keeps that mapping open.

## 5. Troubleshooting

| Symptom | Likely cause / check |
|---|---|
| No handshake ("Connecting…" in the UI, `never` in `vpnit status`) | Security group lacks UDP 51820; `sudo nft list table inet vpnit`; wrong public key or Endpoint; `journalctl -u vpnit@server` with `-v` added to ExecStart |
| Handshake OK, can ping 10.99.0.1, no internet | `sysctl net.ipv4.ip_forward` must be 1; `--wan` interface name wrong (masquerade never matches); check `sudo conntrack -L -s 10.99.0.2` |
| Small pages load, big downloads hang | MTU/MSS: check the MSS clamp rules exist; try `MTU = 1380` on both sides |
| Works, then stops after minutes idle | Client needs `PersistentKeepalive = 25` |
| Client loses the network entirely when it stops | Shouldn't happen (rules are removed on exit). If vpnit was SIGKILLed: `sudo ip rule del pref 32760; sudo ip rule del pref 32761; sudo ip rule del pref 32762` |

## 6. Cost (check current AWS pricing; these are rough us-east-1 figures)

- t3.micro on-demand: about $7–8/month (may be free-tier eligible for new accounts).
- Public IPv4 address (Elastic IP), in use or not: about $3.60/month.
- Data transfer **out** to the internet: first 100 GB/month free, then about $0.09/GB. With a full tunnel, everything
  you download is also uploaded by the server to you, so this is the cost that grows with use.

## 7. Tear down

```sh
sudo systemctl disable --now vpnit@server vpnit-firewall
```

Then in the console: terminate the instance, and **release the Elastic IP** (it keeps billing after the instance is gone).

## 8. Cheaper alternative: Lightsail

Lightsail is AWS's simplified VPS service. Its monthly bundles include the public IPv4 address, the disk and a data
allowance. That makes it cheaper than EC2 for one small server, where the IPv4 address alone costs about as much as
the instance. The binary, scripts and steps 2–7 are the same; only creating the machine and its firewall differ.

**Rough cost (check the current Lightsail pricing page):**

| | Lightsail $5 plan | EC2 t3a.nano |
|---|---|---|
| Instance | 2 vCPU, 512 MB RAM | 2 vCPU, 512 MB RAM |
| Public IPv4 / static IP | included | ~$3.60 extra |
| Disk | 20 GB SSD included | 8 GB gp3, ~$0.65 extra |
| Data transfer | ~1 TB/month included | 100 GB/month free, then ~$0.09/GB |
| **Total** | **≈ $5/month** | **≈ $7.70/month** |

512 MB is plenty: vpnit's native binary uses about 30 MB. Don't build the native image *on* this machine, though;
build it on your own computer (step 0) and copy it.

### 8.1 Create the instance

In the Lightsail console, **Create instance**:

| Setting | Value |
|---|---|
| Region / zone | Where you want your traffic to appear from |
| Platform / blueprint | Linux/Unix → **OS Only** → **Ubuntu 24.04 LTS** |
| SSH key | the default Lightsail key, or upload your own public key |
| Network type | **Dual-stack** (IPv4 + IPv6). Not "IPv6-only": many networks you'll connect from have no IPv6 |
| Plan | the **$5** dual-stack plan (512 MB) |
| Name | e.g. `vpnit` |

Lightsail instances are x86_64, so the binary from step 0 runs as-is.

### 8.2 Attach a static IP

**Networking → Create static IP**, attach it to the instance. This is your server's public address: use it
wherever this guide says *Elastic IP* (`EIP=...` in step 2, `PublicEndpoint` in step 3).

A static IP is free while it's attached to a running instance, but **billed when it isn't attached**. Release it when you
delete the instance.

### 8.3 Firewall (instead of a security group)

Open the instance → **Networking** tab → **IPv4 Firewall**. Lightsail starts with SSH (22) and HTTP (80) open to everyone.
Change it to:

| Application | Protocol | Port | Source |
|---|---|---|---|
| SSH | TCP | 22 | **Restrict to IP address**: your own IP |
| Custom | **UDP** | **51820** | Any IPv4 address |

Delete the **HTTP 80** rule. Under **IPv6 Firewall**, delete everything except UDP 51820 (or keep SSH limited to your
IPv6 address if you have one). **Don't** open 8080: the admin portal (`vpnit portal`) is reached through the VPN,
never from the internet.

As on EC2, this firewall sits in front of the machine and nftables (step 3) is a second one on it.

### 8.4 Continue with steps 2–4

Everything from step 2 on works the same, with the static IP as the address. Things to note:

- **Network interface:** run `ip route show default` and pass the interface it names to `server-setup.sh --wan`.
  It's usually `ens5`, but check rather than assume: a wrong name means NAT never matches and clients get no internet.
- **Lockout recovery** is easier than on EC2: Lightsail's **Connect using SSH** button opens a browser terminal that
  doesn't depend on your SSH firewall rule. Still keep a second session open while you apply the nftables rules.
- **Source/destination check** doesn't exist on Lightsail, and isn't needed: the server NATs.

### 8.5 Data allowance

The included allowance covers a lot, but count it the way Lightsail does. As far as I know Lightsail counts traffic in
**both directions** against it (check the current pricing page). With a full tunnel, every byte you download passes the
server twice: in from the website and out to you. So about **1 TB of allowance ≈ 500 GB of your browsing**. Beyond it,
Lightsail charges per GB. The instance's **Metrics** tab shows how much you've used.

### 8.6 Troubleshooting and tear down

- **No handshake:** check the Lightsail **IPv4 Firewall** has UDP 51820 (instead of the security group in section 5),
  then the rest of the troubleshooting table applies.
- **Tear down:** `sudo systemctl disable --now vpnit@server vpnit-firewall`, then in the console **delete the
  instance**, and under **Networking** **release the static IP**, so it stops billing.
