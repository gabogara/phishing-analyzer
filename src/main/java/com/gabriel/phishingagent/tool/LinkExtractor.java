package com.gabriel.phishingagent.tool;

import com.gabriel.phishingagent.risk.Finding;
import com.gabriel.phishingagent.risk.FindingCode;
import jakarta.mail.MessagingException;
import jakarta.mail.internet.MimeMessage;
import org.jsoup.Jsoup;
import org.jsoup.nodes.Document;
import org.jsoup.nodes.Element;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.net.IDN;
import java.net.URI;
import java.net.URISyntaxException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/*
 Required check extractLinks: finds the web links of the email without ever visiting them,
 and flags the link signals. jsoup only parses the HTML already in memory: it never connects anywhere.
 */
@Component
public class LinkExtractor {

    static final int MAX_STORED_LINKS = 50;

    private static final Pattern URL_IN_TEXT = Pattern.compile("https?://[^\\s<>\"'()\\[\\]{}]+", Pattern.CASE_INSENSITIVE);
    private static final Pattern IPV4_HOST = Pattern.compile("\\d{1,3}(\\.\\d{1,3}){3}");
    private static final Set<String> SHORTENERS = Set.of(
            "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
            "cutt.ly", "rebrand.ly", "shorturl.at", "tiny.cc", "rb.gy");

    public LinkReport analyze(MimeMessage message) {
        EmailContent content;
        try {
            content = EmailContent.read(message);
        } catch (MessagingException | IOException ex) {
            throw new IllegalStateException("Could not read the email body", ex);
        }

        // Keyed by URL: the same link in the text part and the HTML part counts once.
        // HTML is read first, because only HTML links have a display text to compare.
        Map<String, LinkInfo> links = new LinkedHashMap<>();
        int trackingPixels = 0;

        for (String html : content.htmlParts()) {
            Document document = Jsoup.parse(html);
            for (Element anchor : document.select("a[href]")) {
                addLink(links, anchor.attr("href"), anchor.text(), true);
            }
            for (Element image : document.select("img[width=1][height=1]")) {
                trackingPixels++;
            }
        }
        for (String text : content.plainParts()) {
            Matcher matcher = URL_IN_TEXT.matcher(text);
            while (matcher.find()) {
                addLink(links, stripTrailingPunctuation(matcher.group()), null, false);
            }
        }

        List<LinkInfo> all = new ArrayList<>(links.values());
        LinkInfo mostSuspicious = all.stream()
                .reduce((best, candidate) -> candidate.points() > best.points() ? candidate : best)
                .orElse(null);

        return new LinkReport(
                all.size(),
                List.copyOf(all.subList(0, Math.min(all.size(), MAX_STORED_LINKS))),
                all.size() > MAX_STORED_LINKS,
                trackingPixels,
                mostSuspicious == null ? null : mostSuspicious.url(),
                mostSuspicious == null ? null : mostSuspicious.host());
    }

    /* Java rules: one finding per link signal. Repeated codes count once in RiskPolicy. */
    public List<Finding> findings(LinkReport report, Long toolCallId) {
        List<Finding> findings = new ArrayList<>();
        for (LinkInfo link : report.links()) {
            if (link.textMismatch()) {
                findings.add(Finding.system(FindingCode.LINK_TEXT_MISMATCH, toolCallId,
                        "Shows \"" + link.displayText() + "\", points to " + link.host()));
            }
            if (link.shortener()) {
                findings.add(Finding.system(FindingCode.URL_SHORTENER, toolCallId,
                        "Shortened link hides its destination: " + link.url()));
            }
            if (link.ipHost()) {
                findings.add(Finding.system(FindingCode.IP_AS_HOST, toolCallId,
                        "Link points to an IP address: " + link.url()));
            }
            if (link.punycode()) {
                findings.add(Finding.system(FindingCode.PUNYCODE_DOMAIN, toolCallId,
                        "Punycode domain (possible look-alike): " + link.host()));
            }
        }
        return findings;
    }

    private static void addLink(Map<String, LinkInfo> links, String rawUrl, String displayText, boolean fromHtml) {
        String url = rawUrl == null ? "" : rawUrl.strip();
        String lower = url.toLowerCase(Locale.ROOT);
        if (!(lower.startsWith("http://") || lower.startsWith("https://")) || links.containsKey(url)) {
            return; // mailto:, tel:, #anchors and duplicates are skipped
        }
        String host = hostOf(url);
        if (host == null) {
            return; // an unparseable link is skipped and never fails the check
        }

        String text = displayText == null || displayText.isBlank() ? null : displayText.strip();
        boolean textMismatch = textShowsAnotherDomain(text, host);
        boolean shortener = SHORTENERS.stream().anyMatch(s -> host.equals(s) || host.endsWith("." + s));
        boolean ipHost = IPV4_HOST.matcher(host).matches() || host.startsWith("[");
        boolean punycode = host.startsWith("xn--") || host.contains(".xn--");

        int points = (textMismatch ? FindingCode.LINK_TEXT_MISMATCH.points() : 0)
                + (shortener ? FindingCode.URL_SHORTENER.points() : 0)
                + (ipHost ? FindingCode.IP_AS_HOST.points() : 0)
                + (punycode ? FindingCode.PUNYCODE_DOMAIN.points() : 0);

        links.put(url, new LinkInfo(url, host, text, fromHtml, textMismatch, shortener, ipHost, punycode, points));
    }

    /*
     The host of a URL, in lowercase ASCII. Unicode look-alike hosts (pаypal.com with a Cyrillic "а")
     are converted to punycode, so they can be flagged instead of silently skipped.
     */
    static String hostOf(String url) {
        try {
            URI uri = new URI(url);
            String host = uri.getHost();
            if (host == null && uri.getRawAuthority() != null) {
                String authority = uri.getRawAuthority();
                authority = authority.substring(authority.lastIndexOf('@') + 1); // drop user info
                int colon = authority.lastIndexOf(':');
                if (colon > 0) {
                    authority = authority.substring(0, colon); // drop the port
                }
                host = IDN.toASCII(authority, IDN.ALLOW_UNASSIGNED);
            }
            return host == null || host.isBlank() ? null : host.toLowerCase(Locale.ROOT);
        } catch (URISyntaxException | IllegalArgumentException ex) {
            return null;
        }
    }

    private static boolean textShowsAnotherDomain(String text, String host) {
        if (text == null) {
            return false;
        }
        Matcher matcher = HeaderAnalyzer.DOMAIN_LIKE.matcher(text.toLowerCase(Locale.ROOT));
        while (matcher.find()) {
            if (HeaderAnalyzer.differentOrganization(matcher.group(), host)) {
                return true;
            }
        }
        return false;
    }

    private static String stripTrailingPunctuation(String url) {
        String result = url;
        while (!result.isEmpty() && ".,;:!?".indexOf(result.charAt(result.length() - 1)) >= 0) {
            result = result.substring(0, result.length() - 1);
        }
        return result;
    }
}