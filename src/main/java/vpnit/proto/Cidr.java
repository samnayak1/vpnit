package vpnit.proto;

import java.net.InetAddress;
import java.util.Arrays;

/** An IPv4 or IPv6 prefix such as 10.0.0.0/24 or ::/0. Matching works directly on packet bytes (no allocation). */
public final class Cidr {
    private final byte[] address;
    private final int prefix;

    public Cidr(byte[] address, int prefix) {
        if (address.length != 4 && address.length != 16) throw new IllegalArgumentException("bad address length");
        if (prefix < 0 || prefix > address.length * 8) throw new IllegalArgumentException("bad prefix /" + prefix);
        this.address = address.clone();
        this.prefix = prefix;
        // Normalise: clear host bits, so 10.0.0.7/24 is stored as 10.0.0.0/24.
        for (int bit = prefix; bit < address.length * 8; bit++) {
            this.address[bit / 8] &= (byte) ~(0x80 >>> (bit % 8));
        }
    }

    /** Parses "a.b.c.d/n", "x::y/n", or a bare address (= a single host). */
    public static Cidr parse(String s) {
        s = s.trim();
        int slash = s.indexOf('/');
        String host = slash < 0 ? s : s.substring(0, slash);
        byte[] addr;
        try {
            addr = InetAddress.ofLiteral(host).getAddress(); // literal only: never does a DNS lookup
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("not an IP address: " + host);
        }
        int prefix = slash < 0 ? addr.length * 8 : Integer.parseInt(s.substring(slash + 1));
        return new Cidr(addr, prefix);
    }

    public int prefix() {
        return prefix;
    }

    /** Address family size in bytes: 4 or 16. */
    public int addressLength() {
        return address.length;
    }

    /** Does the address at {@code buf[offset..offset+length)} fall inside this prefix? */
    public boolean contains(byte[] buf, int offset, int length) {
        if (length != address.length) return false;
        int fullBytes = prefix / 8;  //keep matching full bytes.
        for (int i = 0; i < fullBytes; i++) {
            if (buf[offset + i] != address[i]) return false;
        }
        int rem = prefix % 8;
        if (rem == 0) return true;
        int mask = (0xff << (8 - rem)) & 0xff;
        return (buf[offset + fullBytes] & mask) == (address[fullBytes] & mask);
    }
    

    public boolean contains(byte[] addr) {
        return contains(addr, 0, addr.length);
    }

    /** Is every address in {@code other} also in this prefix? (10.0.0.0/24 covers 10.0.0.8/29.) */
    public boolean covers(Cidr other) {
        return other.address.length == address.length && other.prefix >= prefix && contains(other.address);
    }

    public boolean isIpv6() {
        return address.length == 16;
    }

    @Override
    public boolean equals(Object o) {
        return o instanceof Cidr c && c.prefix == prefix && Arrays.equals(c.address, address);
    }

    @Override
    public int hashCode() {
        return 31 * Arrays.hashCode(address) + prefix;
    }

    @Override
    public String toString() {
        try {
            return InetAddress.getByAddress(address).getHostAddress() + "/" + prefix;
        } catch (java.net.UnknownHostException e) {
            throw new IllegalStateException(e);
        }
    }
}
