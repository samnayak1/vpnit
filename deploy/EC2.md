# Deploying vpnit on EC2

This sets up one EC2 instance as a vpnit server and your laptop as a full-tunnel client:
all of the laptop's traffic leaves through the instance's Elastic IP.

> vpnit is a learning project and hasn't been audited. In particular it has no handshake-flood (DoS)
> protection yet: every handshake message costs the server a Diffie-Hellman computation.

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

This picks the next free address (10.99.0.2), saves the peer to `server.conf`, applies it to the running server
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
