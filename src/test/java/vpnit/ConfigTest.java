package vpnit;

import org.junit.jupiter.api.Test;
import vpnit.crypto.Keys;

import static org.junit.jupiter.api.Assertions.*;

class ConfigTest {
    final String priv = Keys.encode(Keys.generatePrivateKey());
    final String pub = Keys.encode(Keys.publicKey(Keys.generatePrivateKey()));

    @Test
    void parsesFullConfig() {
        Config c = Config.parse("""
                # client config
                [Interface]
                PrivateKey = %s
                Address = 10.99.0.1/24, fd00::1/64
                MTU = 1400

                [Peer]
                PublicKey = %s
                AllowedIPs = 10.99.0.0/24
                AllowedIPs = 0.0.0.0/0      # repeated keys accumulate
                Endpoint = vpn.example.com:51820
                PersistentKeepalive = 25
                """.formatted(priv, pub));
        assertEquals(2, c.iface().addresses().size());
        assertEquals(1400, c.iface().mtu());
        assertEquals(0, c.iface().listenPort(), "random port by default");
        assertEquals("vpnit0", c.iface().name());
        var p = c.peers().getFirst();
        assertEquals(2, p.allowedIps().size());
        assertEquals("vpn.example.com:51820", p.endpoint());
        assertEquals(25, p.persistentKeepalive());
    }

    @Test
    void reportsLineNumbersForMistakes() {
        var e = assertThrows(IllegalArgumentException.class, () -> Config.parse("""
                [Interface]
                PrivateKey = %s
                Adress = 10.0.0.1/24
                """.formatted(priv)));
        assertTrue(e.getMessage().contains("line 3"), e.getMessage());
    }

    @Test
    void requiresKeysAndPeers() {
        assertThrows(IllegalArgumentException.class, () -> Config.parse("[Interface]\nAddress = 10.0.0.1/24\n"));
        assertThrows(IllegalArgumentException.class, () -> Config.parse("[Interface]\nPrivateKey = " + priv + "\n"));
        assertThrows(IllegalArgumentException.class, () -> Config.parse(
                "[Interface]\nPrivateKey = " + priv + "\n[Peer]\nAllowedIPs = 10.0.0.2/32\n"));
    }
}
