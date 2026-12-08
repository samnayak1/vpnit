package vpnit;

import com.sun.net.httpserver.HttpExchange;

import java.io.IOException;
import java.io.InputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Pattern;

/**
 * Static files bundled in the jar: the Polymorph design system (resources under {@code vpnit/polymorph}, refreshed by
 * {@code scripts/polymorph-update.sh}) and each page's own script. The pages load these from their own origin so
 * every server can keep {@code script-src 'self'; style-src 'self'}.
 */
final class Assets {
    private Assets() {}

    /** URL prefix the pages use for Polymorph. */
    static final String POLYMORPH = "/polymorph/";

    /** Only plain file names, one optional {@code chunks/} level, and the two types Polymorph ships. */
    private static final Pattern POLYMORPH_PATH = Pattern.compile("/polymorph/(chunks/)?[A-Za-z0-9_][A-Za-z0-9_.-]{0,100}\\.(js|css)");

    /** Chunk names carry a content hash (Accordion-i_TnzeMd.js), so a cached copy never goes stale. */
    private static final Pattern HASHED = Pattern.compile(".*-[A-Za-z0-9_-]{8}\\.js");

    private record File(byte[] body, String etag) {}

    private static final Map<String, Optional<File>> cache = new ConcurrentHashMap<>();

    /** True when {@code path} is under {@code /polymorph/}; it is then answered (with the file or a 404). */
    static boolean servePolymorph(HttpExchange ex, String path) throws IOException {
        if (!path.startsWith(POLYMORPH)) return false;
        if (!POLYMORPH_PATH.matcher(path).matches() || path.contains("..")) {
            UiServer.send(ex, 404, "text/plain", "not found");
            return true;
        }
        serve(ex, "/vpnit" + path, HASHED.matcher(path).matches());
        return true;
    }

    /** Answers GET or HEAD with a classpath resource, e.g. {@code /vpnit/ui/ui.js}. */
    static void serve(HttpExchange ex, String resource, boolean immutable) throws IOException {
        String method = ex.getRequestMethod();
        if (!method.equals("GET") && !method.equals("HEAD")) {
            UiServer.send(ex, 405, "text/plain", "method not allowed");
            return;
        }
        Optional<File> f = cache.computeIfAbsent(resource, Assets::load);
        if (f.isEmpty()) {
            UiServer.send(ex, 404, "text/plain", "not found");
            return;
        }
        var h = ex.getResponseHeaders();
        h.set("Cache-Control", immutable ? "public, max-age=31536000, immutable" : "no-cache");
        h.set("ETag", f.get().etag());
        String type = resource.endsWith(".css") ? "text/css; charset=utf-8" : "text/javascript; charset=utf-8";
        if (f.get().etag().equals(ex.getRequestHeaders().getFirst("If-None-Match"))) {
            h.set("Content-Type", type);
            ex.sendResponseHeaders(304, -1);
            return;
        }
        UiServer.send(ex, 200, type, f.get().body());
    }

    private static Optional<File> load(String resource) {
        try (InputStream in = Assets.class.getResourceAsStream(resource)) {
            if (in == null) return Optional.empty();
            byte[] body = in.readAllBytes();
            byte[] sum = MessageDigest.getInstance("SHA-256").digest(body);
            return Optional.of(new File(body, "\"" + HexFormat.of().formatHex(sum, 0, 12) + "\""));
        } catch (IOException | NoSuchAlgorithmException e) {
            throw new IllegalStateException("can't read " + resource, e);
        }
    }

    /** The {@code <head>} lines every page uses to load Polymorph. */
    static String polymorphHead() {
        return """
                <script src="/polymorph/prepaint.js"></script>
                <link rel="stylesheet" href="/polymorph/polymorph.css">
                <link rel="stylesheet" href="/polymorph/theme.css">
                <script type="module" src="/polymorph/polymorph.js"></script>
                """;
    }
}
