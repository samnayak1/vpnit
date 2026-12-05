package vpnit;

import vpnit.crypto.Keys;
import vpnit.proto.Cidr;

import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Server-side client management, shared by `vpnit peer add/list` and the web portal (`vpnit portal`).
 * Every call re-reads the config and the peer store, so the CLI and the portal always see each other's changes.
 */
final class ServerAdmin {
    private ServerAdmin() {}

    static final Pattern NAME = Pattern.compile("[A-Za-z0-9._-]{1,32}");

    /**
     * A newly added client.
     *
     * @param secretInvite true if the invite contains the client's private key (server-generated key pair)
     * @param applied      true if the running server picked it up without a restart
     */
    record Added(String name, String address, Invite invite, boolean secretInvite, boolean applied, String status, String savedTo) {}

    /** One client as shown in lists. {@code handshakeSecondsAgo}: -1 never; null if the server isn't reachable. */
    record Client(String name, String publicKey, String address, String endpoint, Long handshakeSecondsAgo,
                  Long rxBytes, Long txBytes, String addedAt, String ownerEmail) {}

    record Listing(List<Client> clients, boolean serverRunning, String store) {}

    /**
     * Adds a client: picks the next free address, saves it, tells the running server, and builds the invite.
     *
     * @param publicKey the client's own public key (Base64), or null to generate a key pair for it
     * @param endpoint  the server address for the invite, or null to use PublicEndpoint from the config
     */
    static Added add(Path configFile, String name, String publicKey, String endpoint) throws IOException {
        return add(configFile, name, publicKey, endpoint, null, null);
    }

    /** As above, recording who added the device (the sign-up site passes the signed-in user). */
    static synchronized Added add(Path configFile, String name, String publicKey, String endpoint, String owner,
                                  String ownerEmail) throws IOException {
        Config fileCfg = Config.load(configFile);
        PeerStore store = PeerStore.forConfig(configFile, fileCfg);
        Config cfg = PeerStore.effective(configFile, fileCfg);

        if (name == null || !NAME.matcher(name).matches()) {
            throw new IllegalArgumentException("a name may only use letters, digits, '.', '_' and '-' (1 to 32 characters)");
        }
        if (PeerAdmin.findPeer(cfg, name) != null) throw new IllegalArgumentException("a client named " + name + " already exists");
        if (endpoint == null) endpoint = cfg.iface().publicEndpoint();
        if (endpoint == null) {
            throw new IllegalArgumentException("the invite needs the server's public address: add 'PublicEndpoint = <elastic-ip>:"
                    + (cfg.iface().listenPort() == 0 ? 51820 : cfg.iface().listenPort())
                    + "' to [Interface] in " + configFile + ", or pass --endpoint HOST:PORT");
        }

        byte[] privateKey = null;
        byte[] pub;
        if (publicKey != null && !publicKey.isBlank()) {
            pub = Keys.decode(publicKey);
        } else {
            privateKey = Keys.generatePrivateKey();
            pub = Keys.publicKey(privateKey);
        }
        if (PeerAdmin.findPeer(cfg, Keys.encode(pub)) != null) throw new IllegalArgumentException("that public key already belongs to a client");

        Cidr net = PeerAdmin.network(cfg);
        String host = PeerAdmin.format(PeerAdmin.allocateAddress(cfg));
        store.add(name, pub, host + "/32", 0, owner, ownerEmail);

        Path socket = ControlSocket.socketPath(cfg.iface().name());
        String reply = tellDaemon(socket, "add-peer " + Keys.encode(pub) + " " + host + "/32");
        Invite invite = new Invite(endpoint, Keys.publicKey(cfg.iface().privateKey()), host + "/" + net.prefix(), net, privateKey);
        return new Added(name, host, invite, privateKey != null, reply.startsWith("Applied"), reply, store.describe());
    }

    /** All active clients, with live numbers from the running server when it's reachable. */
    static Listing list(Path configFile) throws IOException {
        Config fileCfg = Config.load(configFile);
        PeerStore store = PeerStore.forConfig(configFile, fileCfg);
        Config cfg = PeerStore.effective(configFile, fileCfg);

        Map<String, PeerStore.Row> stored = new HashMap<>();
        for (PeerStore.Row r : store.rows(false)) stored.put(r.publicKey(), r);
        Map<String, String[]> live = new HashMap<>();
        boolean running = false;
        try {
            for (String line : ControlSocket.query(ControlSocket.socketPath(cfg.iface().name()), "peers").split("\n")) {
                String[] f = line.split("\t");
                if (f.length == 5) live.put(f[0], f);
            }
            running = true;
        } catch (IOException e) {
            // not running (or no permission): stored data only
        }

        List<Client> out = new ArrayList<>();
        for (Config.PeerConfig p : cfg.peers()) {
            String key = Keys.encode(p.publicKey());
            String[] f = live.get(key);
            String addr = String.join(", ", p.allowedIps().stream().map(c -> c.toString().replace("/32", "")).toList());
            out.add(new Client(p.name() != null ? p.name() : key.substring(0, 8) + "…", key, addr,
                    f == null || f[1].equals("-") ? null : f[1],
                    f == null ? null : Long.parseLong(f[2]),
                    f == null ? null : Long.parseLong(f[3]),
                    f == null ? null : Long.parseLong(f[4]),
                    stored.containsKey(key) ? stored.get(key).createdAt() : null,
                    stored.containsKey(key) ? stored.get(key).ownerEmail() : null));
        }
        return new Listing(out, running, store.describe());
    }

    /** Active devices added through the sign-up site by this owner (identity-provider subject). */
    static List<PeerStore.Row> devicesOf(Path configFile, String owner) throws IOException {
        Config fileCfg = Config.load(configFile);
        return PeerStore.forConfig(configFile, fileCfg).rows(false).stream().filter(r -> owner.equals(r.owner())).toList();
    }

    /** Revokes one peer and tells the running server. Returns the status message, or null if there was no such peer. */
    static synchronized String remove(Path configFile, byte[] publicKey) throws IOException {
        Config fileCfg = Config.load(configFile);
        if (!PeerStore.forConfig(configFile, fileCfg).remove(publicKey)) return null;
        return tellDaemon(ControlSocket.socketPath(fileCfg.iface().name()), "remove-peer " + Keys.encode(publicKey));
    }

    /** Revokes every device of the owner with this email or subject. Returns the names removed. */
    static synchronized List<String> removeAllOf(Path configFile, String emailOrSubject) throws IOException {
        Config fileCfg = Config.load(configFile);
        List<String> removed = new ArrayList<>();
        for (PeerStore.Row r : PeerStore.forConfig(configFile, fileCfg).rows(false)) {
            if (emailOrSubject.equalsIgnoreCase(String.valueOf(r.ownerEmail())) || emailOrSubject.equals(r.owner())) {
                if (remove(configFile, Keys.decode(r.publicKey())) != null) removed.add(r.name());
            }
        }
        return removed;
    }

    /** Sends a command to the running daemon, and describes the outcome for the user. */
    static String tellDaemon(Path socket, String command) {
        try {
            String reply = ControlSocket.query(socket, command).trim();
            return reply.equals("ok")
                    ? "Applied to the running server: no restart needed."
                    : "Saved, but the running server refused it (" + reply + "); restart the service to apply.";
        } catch (IOException e) {
            return "The server isn't running (or isn't reachable at " + socket + "): it takes effect at the next start.";
        }
    }
}
