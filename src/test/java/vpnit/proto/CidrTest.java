package vpnit.proto;

import org.junit.jupiter.api.Test;

import java.net.InetAddress;

import static org.junit.jupiter.api.Assertions.*;

class CidrTest {
    static byte[] ip(String s) {
        return InetAddress.ofLiteral(s).getAddress();
    }

    @Test
    void ipv4Prefixes() {
        Cidr c = Cidr.parse("10.0.0.7/24");
        assertEquals("10.0.0.0/24", c.toString(), "host bits are cleared");
        assertTrue(c.contains(ip("10.0.0.200")));
        assertFalse(c.contains(ip("10.0.1.1")));
        assertFalse(c.contains(ip("::1")), "family mismatch never matches");

        Cidr odd = Cidr.parse("192.168.64.0/18");
        assertTrue(odd.contains(ip("192.168.127.255")));
        assertFalse(odd.contains(ip("192.168.128.0")));
    }

    @Test
    void defaultRouteAndHost() {
        assertTrue(Cidr.parse("0.0.0.0/0").contains(ip("8.8.8.8")));
        Cidr host = Cidr.parse("10.0.0.2");
        assertEquals(32, host.prefix());
        assertTrue(host.contains(ip("10.0.0.2")));
        assertFalse(host.contains(ip("10.0.0.3")));
    }

    @Test
    void ipv6() {
        Cidr c = Cidr.parse("fd00:1234::/32");
        assertTrue(c.contains(ip("fd00:1234::99")));
        assertFalse(c.contains(ip("fd00:1235::1")));
    }

    @Test
    void rejectsGarbage() {
        assertThrows(IllegalArgumentException.class, () -> Cidr.parse("example.com/24"));
        assertThrows(IllegalArgumentException.class, () -> Cidr.parse("10.0.0.0/33"));
    }
}
