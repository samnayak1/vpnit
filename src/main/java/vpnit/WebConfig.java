package vpnit;

import java.io.IOException;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;

/**
 * Settings of the sign-up site (`vpnit web`), in their own file because they include the Cognito app client's secret:
 *
 * <pre>
 * [Web]
 * PublicUrl = https://join-vpnit.example.com            # what users type; must match the Cognito callback URL
 * Listen = 127.0.0.1:3000                               # where Caddy forwards to (default)
 * Issuer = https://cognito-idp.us-east-1.amazonaws.com/us-east-1_AbCdEf123
 * ClientId = 1h2j3k...
 * ClientSecret = ...                                    # keep this file root:vpnit 0640
 * RequiredGroup = vpn-users                             # only members of this Cognito group may add devices
 * MaxDevices = 3
 * ServerConfig = /etc/vpnit/server.conf                 # the VPN server whose clients this site manages
 * </pre>
 */
record WebConfig(URI publicUrl, String listen, String issuer, String clientId, String clientSecret, String requiredGroup,
                 int maxDevices, Path serverConfig) {

    static WebConfig load(Path file) throws IOException {
        return parse(Files.readString(file));
    }

    static WebConfig parse(String text) {
        Map<String, String> v = new HashMap<>();
        boolean inWeb = false;
        int n = 0;
        for (String raw : text.split("\n", -1)) {
            n++;
            String line = raw.contains("#") ? raw.substring(0, raw.indexOf('#')) : raw;
            line = line.strip();
            if (line.isEmpty()) continue;
            if (line.startsWith("[")) {
                inWeb = line.equalsIgnoreCase("[web]");
                if (!inWeb) throw new IllegalArgumentException("web config line " + n + ": unknown section " + line);
                continue;
            }
            int eq = line.indexOf('=');
            if (!inWeb || eq < 0) throw new IllegalArgumentException("web config line " + n + ": expected key = value inside [Web]");
            String key = line.substring(0, eq).strip().toLowerCase(Locale.ROOT);
            if (!java.util.Set.of("publicurl", "listen", "issuer", "clientid", "clientsecret", "requiredgroup", "maxdevices",
                    "serverconfig").contains(key)) {
                throw new IllegalArgumentException("web config line " + n + ": unknown key " + line.substring(0, eq).strip());
            }
            v.put(key, line.substring(eq + 1).strip());
        }
        Map<String, String> names = Map.of("publicurl", "PublicUrl", "issuer", "Issuer", "clientid", "ClientId",
                "clientsecret", "ClientSecret", "requiredgroup", "RequiredGroup");
        for (String required : new String[] {"publicurl", "issuer", "clientid", "clientsecret", "requiredgroup"}) {
            if (v.getOrDefault(required, "").isEmpty()) {
                throw new IllegalArgumentException("web config is missing " + names.get(required) + " (see deploy/web.conf.example)");
            }
        }
        URI url = URI.create(v.get("publicurl").replaceAll("/+$", ""));
        if (url.getHost() == null || !(url.getScheme().equals("https") || url.getScheme().equals("http"))) {
            throw new IllegalArgumentException("PublicUrl must look like https://join-vpnit.example.com");
        }
        int max = Integer.parseInt(v.getOrDefault("maxdevices", "3"));
        if (max < 1 || max > 50) throw new IllegalArgumentException("MaxDevices must be between 1 and 50");
        return new WebConfig(url, v.getOrDefault("listen", "127.0.0.1:3000"), v.get("issuer"), v.get("clientid"),
                v.get("clientsecret"), v.get("requiredgroup"), max,
                Path.of(v.getOrDefault("serverconfig", "/etc/vpnit/server.conf")));
    }

    /** Behind Caddy the site is https, so cookies get the Secure flag and the __Host- prefix. */
    boolean secure() {
        return publicUrl.getScheme().equals("https");
    }

    /** The Host header browsers send for PublicUrl, e.g. join-vpnit.example.com. */
    String host() {
        return publicUrl.getPort() == -1 ? publicUrl.getHost() : publicUrl.getHost() + ":" + publicUrl.getPort();
    }

    String origin() {
        return publicUrl.getScheme() + "://" + host();
    }

    String callbackUrl() {
        return origin() + "/callback";
    }
}
