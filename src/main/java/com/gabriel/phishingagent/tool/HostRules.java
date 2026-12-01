package com.gabriel.phishingagent.tool;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

/*
 Shared rules about hosts taken from an email: 
 is it a real domain, an IP, a public IP?
 Pure functions: no network access here.
 */
final class HostRules {

    // Reserved names never exist in a registry or on the internet
    static final Set<String> RESERVED_TLDS = Set.of("example", "test", "invalid", "localhost", "local");

    private static final Pattern IPV4 = Pattern.compile("^\\d{1,3}(\\.\\d{1,3}){3}$");
    // Only plain ASCII domains: no slashes, no spaces, nothing that could be injected into a URL
    private static final Pattern DOMAIN = Pattern.compile("^[a-z0-9-]+(\\.[a-z0-9-]+)+$");

    private HostRules() {
    }

    static String normalize(String host) {
        String value = host.strip().toLowerCase(Locale.ROOT);
        return value.endsWith(".") ? value.substring(0, value.length() - 1) : value;
    }

    /* A real domain name: not an IP, well formed, and not under a reserved TLD. */
    static boolean isDomainName(String host) {
        if (host == null || host.isBlank() || host.startsWith("[")) {
            return false;
        }
        String domain = normalize(host);
        if (IPV4.matcher(domain).matches() || !DOMAIN.matcher(domain).matches()) {
            return false;
        }
        String tld = domain.substring(domain.lastIndexOf('.') + 1);
        return !RESERVED_TLDS.contains(tld);
    }

    static boolean isIpv4Literal(String host) {
        return host != null && IPV4.matcher(normalize(host)).matches();
    }

    /* True for internet-routable IPv4 addresses. Never does a DNS lookup. */
    static boolean isPublicIpv4(String ip) {
        if (ip == null || !IPV4.matcher(ip).matches()) {
            return false;
        }
        String[] parts = ip.split("\\.");
        byte[] bytes = new byte[4];
        for (int i = 0; i < 4; i++) {
            int value = Integer.parseInt(parts[i]);
            if (value > 255) {
                return false;
            }
            bytes[i] = (byte) value;
        }

        InetAddress address;
        try {
            // getByAddress builds the address from bytes: it never touches the network
            address = InetAddress.getByAddress(bytes);
        } catch (UnknownHostException ex) {
            return false;
        }

        int first = bytes[0] & 0xFF;
        int second = bytes[1] & 0xFF;
        boolean thisNetwork = first == 0;                       // 0.0.0.0/8
        boolean reserved = first >= 240;                        // 240.0.0.0/4 and broadcast
        boolean carrierNat = first == 100 && (second & 0xC0) == 64; // 100.64.0.0/10

        return !(thisNetwork || reserved || carrierNat
                || address.isLoopbackAddress()    // 127.0.0.0/8
                || address.isLinkLocalAddress()   // 169.254.0.0/16
                || address.isSiteLocalAddress()   // 10/8, 172.16/12, 192.168/16
                || address.isMulticastAddress()); // 224.0.0.0/4
    }
}