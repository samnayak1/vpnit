package vpnit;

import vpnit.crypto.Keys;
import vpnit.proto.Cidr;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Everything a client needs to connect, as one pasteable string: {@code vpnit1:<base64url of key=value lines>}.
 *
 * <p>Two kinds:
 * <ul>
 *   <li><b>With a private key</b> ({@code vpnit peer add alice}): the server generated the client's key pair.
 *       Simplest for the user, but the invite is then a secret: anyone holding it can connect as alice.</li>
 *   <li><b>Without</b> ({@code vpnit peer add alice --pubkey KEY}): the client generated its own key pair and only
 *       sent its public key. The invite is not secret, and the private key never left the client.</li>
 * </ul>
 */
public record Invite(String endpoint, byte[] serverPublicKey, String address, Cidr network, byte[] clientPrivateKey) {
    private static final String PREFIX = "vpnit1:";

    public Invite {
        Main.parseHostPortUnresolved(endpoint);
        if (serverPublicKey == null || serverPublicKey.length != Keys.KEY_LEN) throw new IllegalArgumentException("bad server key");
        if (!address.contains("/")) throw new IllegalArgumentException("address needs a prefix");
        Cidr.parse(address);
    }

    public boolean hasPrivateKey() {
        return clientPrivateKey != null;
    }

    public String encode() {
        Map<String, String> m = new LinkedHashMap<>();
        m.put("endpoint", endpoint);
        m.put("server", Keys.encode(serverPublicKey));
        m.put("address", address);
        m.put("network", network.toString());
        if (clientPrivateKey != null) m.put("key", Keys.encode(clientPrivateKey));
        StringBuilder sb = new StringBuilder();
        m.forEach((k, v) -> sb.append(k).append('=').append(v).append('\n'));
        return PREFIX + Base64.getUrlEncoder().withoutPadding().encodeToString(sb.toString().getBytes(StandardCharsets.UTF_8));
    }

    public static Invite decode(String s) {
        s = s.strip();
        if (!s.startsWith(PREFIX)) throw new IllegalArgumentException("not a vpnit invite (should start with " + PREFIX + ")");
        String body;
        try {
            body = new String(Base64.getUrlDecoder().decode(s.substring(PREFIX.length())), StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("invite is damaged (not valid base64); copy it again in full");
        }
        Map<String, String> m = new LinkedHashMap<>();
        for (String line : body.split("\n")) {
            int eq = line.indexOf('=');
            if (eq > 0) m.put(line.substring(0, eq), line.substring(eq + 1));
        }
        for (String required : new String[] {"endpoint", "server", "address", "network"}) {
            if (!m.containsKey(required)) throw new IllegalArgumentException("invite is missing '" + required + "'");
        }
        return new Invite(m.get("endpoint"), Keys.decode(m.get("server")), m.get("address"),
                Cidr.parse(m.get("network")), m.containsKey("key") ? Keys.decode(m.get("key")) : null);
    }

    /** The client config this invite describes. {@code fullTunnel} routes all traffic through the server. */
    public String toClientConfig(byte[] privateKey, boolean fullTunnel) {
        String allowed = fullTunnel ? "0.0.0.0/0, ::/0" : network.toString();
        return """
                # Written by vpnit
                [Interface]
                PrivateKey = %s
                Address = %s
                Name = vpnit0

                [Peer]
                PublicKey = %s
                Endpoint = %s
                AllowedIPs = %s
                PersistentKeepalive = 25
                """.formatted(Keys.encode(privateKey), address, Keys.encode(serverPublicKey), endpoint, allowed);
    }
}
