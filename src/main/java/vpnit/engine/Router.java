package vpnit.engine;

import vpnit.proto.Cidr;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Cryptokey routing (WireGuard's "AllowedIPs"). The same table answers two
 * questions:
 * <ul>
 * <li>Outgoing: which peer should this destination IP be encrypted to?</li>
 * <li>Incoming: is the peer that sent this (authenticated) packet allowed to
 * use this source IP?
 * Without that check, client A could send packets pretending to be client
 * B.</li>
 * </ul>
 * Longest prefix wins, like the kernel routing table. A linear scan is fine for
 * a handful of peers.
 */
final class Router {
    private record Route(Cidr cidr, Peer peer) {
    }

    private final List<Route> routes;

    Router(List<Peer> peers) {
        Map<Cidr, Peer> seen = new HashMap<>();
        List<Route> list = new ArrayList<>();
        for (Peer p : peers) {
            for (Cidr c : p.allowedIps()) {
                Peer other = seen.putIfAbsent(c, p);
                if (other != null) {
                    throw new IllegalArgumentException(
                            "AllowedIPs " + c + " assigned to two peers: " + other + " and " + p);
                }
                list.add(new Route(c, p));
            }
        }
        list.sort(Comparator.comparingInt((Route r) -> r.cidr().prefix()).reversed());
        this.routes = List.copyOf(list);
    }

    /** Peer owning the address at {@code buf[offset..offset+length)}, or null. */

    /*
     * Given an IP address,
     * find the peer whose AllowedIPs/CIDR route contains it.
     * address = [10,0,0,0]
       prefix  = 24
     * 
     * 10.0.0.0/24
     * 
     * it checks whether an address like:
     * 
     * Plain Text
     * 10.0.0.42
     */
    Peer lookup(byte[] buf, int offset, int length) {
        for (Route r : routes) {
            if (r.cidr().contains(buf, offset, length)) {
                return r.peer();
            }
        }

        return null;
    }
}
