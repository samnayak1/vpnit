package vpnit;

import vpnit.crypto.Keys;
import vpnit.proto.Cidr;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

/**
 * Writes a client config from an invite or from manually entered details. Shared by `vpnit join` and the web UI.
 *
 * <p>Where the client's private key comes from:
 * <ol>
 *   <li>the invite, if the server generated it ({@code vpnit peer add alice}), else</li>
 *   <li>the existing config file, else</li>
 *   <li>{@code client.key} next to the config, created by "Generate my key" in the UI, so the user can send the
 *       public key to the admin before an invite exists ({@code vpnit peer add alice --pubkey KEY}).</li>
 * </ol>
 */
final class ClientSetup {
    private ClientSetup() {}

    /** @param generatedKey true if a brand-new key was created, so the server doesn't know it yet */
    record Result(String publicKey, boolean generatedKey) {}

    static Path keyFile(Path config) {
        String n = config.getFileName().toString();
        return config.resolveSibling((n.endsWith(".conf") ? n.substring(0, n.length() - 5) : n) + ".key");
    }

    /** The client's private key from the config or the key file, or null if there is none yet. */
    static byte[] findPrivateKey(Path config) {
        try {
            if (Files.exists(config)) return Config.load(config).iface().privateKey();
        } catch (IOException | IllegalArgumentException ignored) {
            // unreadable or half-written config: fall through to the key file
        }
        try {
            Path k = keyFile(config);
            if (Files.exists(k)) return Keys.decode(Files.readString(k));
        } catch (IOException | IllegalArgumentException ignored) {
        }
        return null;
    }

    /** Returns this client's public key, creating {@code client.key} (0600) if no key exists yet. */
    static String ensureKey(Path config) throws IOException {
        byte[] priv = findPrivateKey(config);
        if (priv == null) {
            priv = Keys.generatePrivateKey();
            Main.writePrivateFile(keyFile(config), Keys.encode(priv) + "\n");
        }
        return Keys.encode(Keys.publicKey(priv));
    }

    static Result fromInvite(Path config, Invite invite, boolean fullTunnel) throws IOException {
        byte[] priv = invite.hasPrivateKey() ? invite.clientPrivateKey() : findPrivateKey(config);
        if (priv == null) {
            throw new IllegalArgumentException("this invite was made for a key you generated yourself, but no key was found in "
                    + config + " or " + keyFile(config) + ". Generate one (\"Generate my key\" in `vpnit ui`), send the public "
                    + "key to the admin, and ask for a new invite; or ask for an invite made with plain `vpnit peer add`.");
        }
        write(config, invite.toClientConfig(priv, fullTunnel));
        return new Result(Keys.encode(Keys.publicKey(priv)), false);
    }

    /** Manual setup: the user typed the server's details. Uses the existing key, or makes one the server must learn. */
    static Result manual(Path config, String endpoint, String serverPublicKey, String address, boolean fullTunnel)
            throws IOException {
        if (!address.contains("/")) throw new IllegalArgumentException("your address needs a prefix, e.g. 10.99.0.2/24");
        Invite asInvite = new Invite(endpoint.strip(), Keys.decode(serverPublicKey), address.strip(),
                Cidr.parse(address.strip()), null);
        byte[] priv = findPrivateKey(config);
        boolean generated = priv == null;
        if (generated) priv = Keys.generatePrivateKey();
        write(config, asInvite.toClientConfig(priv, fullTunnel));
        return new Result(Keys.encode(Keys.publicKey(priv)), generated);
    }

    private static void write(Path config, String text) throws IOException {
        Config.parse(text); // never write a config that `up` would reject
        Main.writePrivateFile(config, text);
    }

    /** "full" if the config routes everything through the VPN, else "split". */
    static String mode(Config cfg) {
        List<Cidr> allowed = cfg.peers().isEmpty() ? List.of() : cfg.peers().getFirst().allowedIps();
        return allowed.stream().anyMatch(c -> c.prefix() == 0) ? "full" : "split";
    }
}
