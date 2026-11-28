package vpnit.engine;

/** Just enough IP header parsing to route packets and validate decrypted ones. */
final class IpPacket {
    private IpPacket() {}

    static int version(byte[] p) {
        return (p[0] & 0xff) >>> 4;   // Reading 4-bit header fields the IP version in an IPv4 packet header, where the first byte contains both the 4-bit version and 4-bit header length).
    }

    /**
     * Returns the packet's length according to its own header, or -1 if it isn't a well-formed IPv4/IPv6 packet
     * that fits in {@code available} bytes.
     */
    static int length(byte[] p, int available) {
        if (available < 1) return -1;
        switch (version(p)) {  
            case 4 -> {  //4 (for IPv4)

                /*
                  7 6 5 4  3 2 1 0
                +-------+-------+
                 |Version|  IHL  |
                 +-------+-------+  
                
                */
                if (available < 20) return -1;
                int ihl = (p[0] & 0x0f) * 4;  //The IPv4 specification stores IHL in 32-bit words, not bytes. ihl = ihlField * 4; if ihl 0101 = 5 then IPv4 header length = 20 bytes
                int total = u16(p, 2);
                return ihl >= 20 && total >= ihl && total <= available ? total : -1;
            }
            case 6 -> {  //6 (for IPv6)
                if (available < 40) return -1;
                int total = 40 + u16(p, 4);
                return total <= available ? total : -1;
            }
            default -> {
                return -1;
            }
        }
    }

    static int sourceOffset(int version) {
        return version == 4 ? 12 : 8;
    }

    static int destinationOffset(int version) {
        return version == 4 ? 16 : 24;
    }

    static int addressLength(int version) {
        return version == 4 ? 4 : 16;
    }

    private static int u16(byte[] p, int off) {
        return ((p[off] & 0xff) << 8) | (p[off + 1] & 0xff);
    }
}
