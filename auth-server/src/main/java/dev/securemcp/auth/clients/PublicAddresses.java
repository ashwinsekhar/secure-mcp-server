package dev.securemcp.auth.clients;

import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.util.Arrays;

/**
 * Whether an address is on the public internet: the only addresses a metadata document may
 * be fetched from (docs/adr/0008). Everything else could reach something inside the
 * deployment, such as the database, Redis, the cloud metadata service (169.254.169.254) or
 * the other services' admin ports.
 */
public final class PublicAddresses {

    /** IPv4 ranges that are not publicly routable (RFC 6890 and friends), as {prefix, length}. */
    private static final int[][] BLOCKED_V4 = {
            {ip(0, 0, 0, 0), 8},        // "this" network
            {ip(10, 0, 0, 0), 8},       // private
            {ip(100, 64, 0, 0), 10},    // carrier-grade NAT
            {ip(127, 0, 0, 0), 8},      // loopback
            {ip(169, 254, 0, 0), 16},   // link-local, including cloud metadata services
            {ip(172, 16, 0, 0), 12},    // private
            {ip(192, 0, 0, 0), 24},     // IETF protocol assignments
            {ip(192, 0, 2, 0), 24},     // documentation
            {ip(192, 88, 99, 0), 24},   // 6to4 relay anycast
            {ip(192, 168, 0, 0), 16},   // private
            {ip(198, 18, 0, 0), 15},    // benchmarking
            {ip(198, 51, 100, 0), 24},  // documentation
            {ip(203, 0, 113, 0), 24},   // documentation
            {ip(224, 0, 0, 0), 4},      // multicast
            {ip(240, 0, 0, 0), 4},      // reserved, and broadcast
    };

    private PublicAddresses() {
    }

    public static boolean isPublic(InetAddress address) {
        if (address instanceof Inet4Address v4) {
            return isPublicV4(v4.getAddress());
        }
        if (address instanceof Inet6Address v6) {
            return isPublicV6(v6.getAddress());
        }
        return false;
    }

    private static boolean isPublicV4(byte[] bytes) {
        int value = ((bytes[0] & 0xff) << 24) | ((bytes[1] & 0xff) << 16) | ((bytes[2] & 0xff) << 8) | (bytes[3] & 0xff);
        for (int[] range : BLOCKED_V4) {
            int mask = range[1] == 0 ? 0 : -1 << (32 - range[1]);
            if ((value & mask) == (range[0] & mask)) {
                return false;
            }
        }
        return true;
    }

    private static boolean isPublicV6(byte[] b) {
        // IPv4 inside IPv6: judged by the IPv4 address it carries.
        if (startsWith(b, new byte[10]) && (b[10] & 0xff) == 0xff && (b[11] & 0xff) == 0xff) {
            return isPublicV4(Arrays.copyOfRange(b, 12, 16));   // ::ffff:a.b.c.d (mapped)
        }
        if (startsWith(b, new byte[12])) {
            return false;                                        // ::, ::1 and IPv4-compatible
        }
        if ((b[0] & 0xff) == 0x00 && (b[1] & 0xff) == 0x64 && (b[2] & 0xff) == 0xff && (b[3] & 0xff) == 0x9b) {
            return isPublicV4(Arrays.copyOfRange(b, 12, 16));   // 64:ff9b::/96 (NAT64)
        }
        if ((b[0] & 0xff) == 0x20 && (b[1] & 0xff) == 0x02) {
            return isPublicV4(Arrays.copyOfRange(b, 2, 6));     // 2002::/16 (6to4)
        }
        int first = b[0] & 0xff;
        if ((first & 0xfe) == 0xfc) {
            return false;                                        // fc00::/7 unique local
        }
        if (first == 0xfe && (b[1] & 0xc0) == 0x80) {
            return false;                                        // fe80::/10 link-local
        }
        if (first == 0xfe && (b[1] & 0xc0) == 0xc0) {
            return false;                                        // fec0::/10 site-local
        }
        if (first == 0xff) {
            return false;                                        // multicast
        }
        if (first == 0x20 && (b[1] & 0xff) == 0x01 && (b[2] & 0xff) == 0x0d && (b[3] & 0xff) == 0xb8) {
            return false;                                        // 2001:db8::/32 documentation
        }
        if (first == 0x20 && (b[1] & 0xff) == 0x01 && b[2] == 0 && b[3] == 0) {
            return false;                                        // 2001::/32 Teredo
        }
        // Only global unicast (2000::/3) is public.
        return (first & 0xe0) == 0x20;
    }

    private static boolean startsWith(byte[] bytes, byte[] prefix) {
        return Arrays.equals(Arrays.copyOf(bytes, prefix.length), prefix);
    }

    private static int ip(int a, int b, int c, int d) {
        return (a << 24) | (b << 16) | (c << 8) | d;
    }
}
