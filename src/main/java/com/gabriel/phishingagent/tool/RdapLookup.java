package com.gabriel.phishingagent.tool;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.gabriel.phishingagent.risk.Finding;
import com.gabriel.phishingagent.risk.FindingCode;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;
import tools.jackson.databind.json.JsonMapper;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

/*
 Required check rdapLookup: when was the most suspicious domain registered?
 A domain younger than 30 days produces YOUNG_DOMAIN.
 */
@Component
@RequiredArgsConstructor
public class RdapLookup {

    static final int YOUNG_DOMAIN_DAYS = 30;
    static final int MAX_ATTEMPTS = 3;

    // Reserved names (RFC 2606 / RFC 6761) never exist in a registry
    private static final Set<String> RESERVED_TLDS = Set.of("example", "test", "invalid", "localhost", "local");
    private static final Pattern IPV4 = Pattern.compile("^\\d{1,3}(\\.\\d{1,3}){3}$");
    // Only plain ASCII domains reach the URL: no slashes, no spaces, nothing to inject into the path
    private static final Pattern DOMAIN = Pattern.compile("^[a-z0-9-]+(\\.[a-z0-9-]+)+$");

    private static final JsonMapper JSON = JsonMapper.builder().build();

    private final RdapClient client;
    private final Clock clock;

    /* False means NOT_APPLICABLE: there is no registered domain to ask about. */
    public boolean appliesTo(String host) {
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

    public RdapReport lookup(String host) {
        String domain = normalize(host);
        for (String candidate : candidates(domain)) {
            Optional<String> body = client.fetchDomain(candidate);
            if (body.isPresent()) {
                return report(host, candidate, body.get());
            }
        }
        throw new IllegalStateException("No RDAP record found for " + domain);
    }

    public List<Finding> findings(RdapReport report, Long toolCallId) {
        if (report.ageDays() >= YOUNG_DOMAIN_DAYS) {
            return List.of();
        }
        String detail = "Domain " + report.domain() + " was registered " + report.ageDays()
                + " days ago (" + report.registeredAt().substring(0, 10) + ")";
        return List.of(Finding.system(FindingCode.YOUNG_DOMAIN, toolCallId, detail));
    }

    /* "a.b.paypa1.com" → ["paypa1.com", "b.paypa1.com", "a.b.paypa1.com"], at most MAX_ATTEMPTS. */
    static List<String> candidates(String domain) {
        String[] labels = domain.split("\\.");
        List<String> result = new ArrayList<>();
        for (int size = 2; size <= labels.length && result.size() < MAX_ATTEMPTS; size++) {
            result.add(String.join(".", Arrays.copyOfRange(labels, labels.length - size, labels.length)));
        }
        return result;
    }

    private RdapReport report(String host, String domain, String body) {
        RdapResponse response = JSON.readValue(body, RdapResponse.class);
        Instant registered = Optional.ofNullable(response.events()).orElse(List.of()).stream()
                .filter(event -> "registration".equalsIgnoreCase(event.eventAction()))
                .map(event -> OffsetDateTime.parse(event.eventDate()).toInstant())
                .findFirst()
                .orElseThrow(() -> new IllegalStateException("RDAP record for " + domain + " has no registration date"));

        // Math.max: a registry clock slightly ahead of ours must not produce negative ages
        long ageDays = Math.max(0, Duration.between(registered, clock.instant()).toDays());
        return new RdapReport(host, domain, registered.atOffset(ZoneOffset.UTC).toString(), ageDays);
    }

    private static String normalize(String host) {
        String domain = host.strip().toLowerCase(Locale.ROOT);
        return domain.endsWith(".") ? domain.substring(0, domain.length() - 1) : domain;
    }

    // Only the fields we use. RDAP responses have many more; they are ignored.
    @JsonIgnoreProperties(ignoreUnknown = true)
    record RdapResponse(List<RdapEvent> events) {
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    record RdapEvent(String eventAction, String eventDate) {
    }
}