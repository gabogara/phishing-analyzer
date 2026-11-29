package com.gabriel.phishingagent.tool;

import com.gabriel.phishingagent.risk.Finding;
import com.gabriel.phishingagent.risk.FindingCode;
import jakarta.mail.MessagingException;
import jakarta.mail.internet.AddressException;
import jakarta.mail.internet.InternetAddress;
import jakarta.mail.internet.MimeMessage;
import org.springframework.stereotype.Component;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/*
 Required check headerAnalysis: reads authentication results, sender addresses,
 the declared mail client and the public IPs of the Received chain.
 It never connects anywhere: it only reads the email already in memory.
 */
@Component
public class HeaderAnalyzer {

    static final String UNKNOWN = "unknown";

    private static final Pattern IPV4 = Pattern.compile("(?<![\\d.])(\\d{1,3}(?:\\.\\d{1,3}){3})(?![\\d.])");
    private static final Pattern DOMAIN_LIKE = Pattern.compile("(?:[a-z0-9-]+\\.)+[a-z]{2,}");

    public HeaderReport analyze(MimeMessage message) {
        try {
            // With a null delimiter, only the first (topmost) header is returned:
            // the one added by the server that received the email
            String authenticationResults = message.getHeader("Authentication-Results", null);

            InternetAddress from = firstAddress(message.getHeader("From", ","));
            // Read the raw header: getReplyTo() returns From when there is no Reply-To
            InternetAddress replyTo = firstAddress(message.getHeader("Reply-To", ","));
            InternetAddress returnPath = firstAddress(message.getHeader("Return-Path", null));

            return new HeaderReport(
                    authenticationResults != null,
                    authenticationValue(authenticationResults, "spf"),
                    authenticationValue(authenticationResults, "dkim"),
                    authenticationValue(authenticationResults, "dmarc"),
                    addressOf(from),
                    displayNameOf(from),
                    domainOf(from),
                    addressOf(replyTo),
                    domainOf(replyTo),
                    addressOf(returnPath),
                    domainOf(returnPath),
                    domainAfterAt(message.getHeader("Message-ID", null)),
                    firstNonBlank(message.getHeader("X-Mailer", null), message.getHeader("User-Agent", null)),
                    receivedPublicIps(message.getHeader("Received")));
        } catch (MessagingException ex) {
            throw new IllegalStateException("Could not read the email headers", ex);
        }
    }

    /* Java rules: which findings these headers produce. 
    Missing information never adds points. */
    public List<Finding> findings(HeaderReport report, Long toolCallId) {
        List<Finding> findings = new ArrayList<>();

        if ("fail".equals(report.dmarc())) {
            findings.add(Finding.system(FindingCode.DMARC_FAIL, toolCallId, "DMARC result: fail"));
        }
        if ("fail".equals(report.spf()) || "softfail".equals(report.spf())) {
            findings.add(Finding.system(FindingCode.SPF_FAIL, toolCallId, "SPF result: " + report.spf()));
        }
        if ("fail".equals(report.dkim())) {
            findings.add(Finding.system(FindingCode.DKIM_FAIL, toolCallId, "DKIM result: fail"));
        }
        if (differentOrganization(report.replyToDomain(), report.fromDomain())) {
            findings.add(Finding.system(FindingCode.REPLY_TO_MISMATCH, toolCallId,
                    "Reply-To domain " + report.replyToDomain() + " differs from From domain " + report.fromDomain()));
        }
        if (differentOrganization(report.returnPathDomain(), report.fromDomain())) {
            findings.add(Finding.system(FindingCode.RETURN_PATH_MISMATCH, toolCallId,
                    "Return-Path domain " + report.returnPathDomain() + " differs from From domain " + report.fromDomain()));
        }
        if (displayNameShowsAnotherDomain(report.fromDisplayName(), report.fromDomain())) {
            findings.add(Finding.system(FindingCode.DISPLAY_NAME_SPOOFING, toolCallId,
                    "Display name \"" + report.fromDisplayName() + "\" shows a domain other than " + report.fromDomain()));
        }
        return findings;
    }

    // ---------- Authentication ----------

    private static String authenticationValue(String header, String method) {
        if (header == null) {
            return UNKNOWN; // absence is not a pass: it is unknown, and adds no points
        }
        Matcher matcher = Pattern.compile("\\b" + method + "\\s*=\\s*([a-zA-Z]+)", Pattern.CASE_INSENSITIVE)
                .matcher(header);
        return matcher.find() ? matcher.group(1).toLowerCase(Locale.ROOT) : UNKNOWN;
    }

    // ---------- Addresses ----------

    private static InternetAddress firstAddress(String headerValue) {
        if (headerValue == null || headerValue.isBlank()) {
            return null;
        }
        try {
            InternetAddress[] addresses = InternetAddress.parseHeader(headerValue, false);
            return addresses.length > 0 ? addresses[0] : null;
        } catch (AddressException ex) {
            return null; // a malformed address does not stop the check
        }
    }

    private static String addressOf(InternetAddress address) {
        return address == null ? null : address.getAddress();
    }

    private static String displayNameOf(InternetAddress address) {
        if (address == null || address.getPersonal() == null || address.getPersonal().isBlank()) {
            return null;
        }
        return address.getPersonal().strip();
    }

    private static String domainOf(InternetAddress address) {
        return address == null ? null : domainAfterAt(address.getAddress());
    }

    static String domainAfterAt(String value) {
        if (value == null) {
            return null;
        }
        int at = value.lastIndexOf('@');
        if (at < 0) {
            return null;
        }
        String domain = value.substring(at + 1).replace(">", "").strip().toLowerCase(Locale.ROOT);
        return domain.isEmpty() ? null : domain;
    }

    /*
     Two domains belong to the same organization when they are equal or one is a subdomain of the other
    (mail.example.com and example.com). Simple on purpose: no public suffix list in the MVP.
     */
    static boolean differentOrganization(String domain, String reference) {
        if (domain == null || reference == null) {
            return false; // missing data never produces a finding
        }
        return !(domain.equals(reference)
                || domain.endsWith("." + reference)
                || reference.endsWith("." + domain));
    }

    private static boolean displayNameShowsAnotherDomain(String displayName, String fromDomain) {
        if (displayName == null || fromDomain == null) {
            return false;
        }
        Matcher matcher = DOMAIN_LIKE.matcher(displayName.toLowerCase(Locale.ROOT));
        while (matcher.find()) {
            if (differentOrganization(matcher.group(), fromDomain)) {
                return true;
            }
        }
        return false;
    }

    // ---------- Mailer ----------

    private static String firstNonBlank(String first, String second) {
        if (first != null && !first.isBlank()) {
            return first.strip();
        }
        return second == null || second.isBlank() ? null : second.strip();
    }

    // ---------- Received chain ----------

    private static List<String> receivedPublicIps(String[] receivedHeaders) {
        if (receivedHeaders == null) {
            return List.of();
        }
        Set<String> ips = new LinkedHashSet<>();
        for (String header : receivedHeaders) {
            Matcher matcher = IPV4.matcher(header);
            while (matcher.find()) {
                String ip = matcher.group(1);
                if (isPublicIpv4(ip)) {
                    ips.add(ip);
                }
            }
        }
        return List.copyOf(ips);
    }

    /* Built from the 4 numbers directly: InetAddress.getByAddress never does a DNS lookup. */
    static boolean isPublicIpv4(String ip) {
        String[] parts = ip.split("\\.");
        byte[] bytes = new byte[4];
        for (int i = 0; i < 4; i++) {
            int octet = Integer.parseInt(parts[i]);
            if (octet > 255) {
                return false;
            }
            bytes[i] = (byte) octet;
        }
        int first = Integer.parseInt(parts[0]);
        int second = Integer.parseInt(parts[1]);
        if (first == 100 && second >= 64 && second <= 127) {
            return false; // carrier-grade NAT (100.64.0.0/10)
        }
        try {
            InetAddress address = InetAddress.getByAddress(bytes);
            return !(address.isSiteLocalAddress() || address.isLoopbackAddress() || address.isLinkLocalAddress()
                    || address.isAnyLocalAddress() || address.isMulticastAddress());
        } catch (UnknownHostException ex) {
            return false;
        }
    }
}