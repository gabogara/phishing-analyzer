package com.gabriel.phishingagent.tool;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;
import com.gabriel.phishingagent.risk.RequiredCheck;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;
import tools.jackson.databind.json.JsonMapper;

import java.util.List;

/*
 Required check ipInfo: where is the most suspicious host hosted, and by which company?
 Context for the AI and the reader. 
 It produces no findings.
 */
@Component
@RequiredArgsConstructor
public class IpInfoLookup implements DomainCheck<IpInfoReport> {

    static final int MAX_RESOLVED_IPS = 5;

    private static final JsonMapper JSON = JsonMapper.builder().build();

    private final DnsResolver dns;
    private final IpInfoClient client;

    @Override
    public RequiredCheck requiredCheck() {
        return RequiredCheck.IP_INFO;
    }

    /* False means NOT_APPLICABLE: there is no public address to ask about. */
    @Override
    public boolean appliesTo(String host) {
        if (HostRules.isIpv4Literal(host)) {
            return HostRules.isPublicIpv4(HostRules.normalize(host));
        }
        return HostRules.isDomainName(host);
    }

    @Override
    public IpInfoReport lookup(String host) {
        String normalized = HostRules.normalize(host);

        // An IP host (http://45.33.12.8/login) needs no DNS
        List<String> resolved = HostRules.isIpv4Literal(normalized)
                ? List.of(normalized)
                : dns.resolveIpv4(normalized);

        // Private addresses say nothing about where the site is hosted
        List<String> publicIps = resolved.stream()
                .filter(ip -> HostRules.isPublicIpv4(ip))
                .distinct()
                .limit(MAX_RESOLVED_IPS)
                .toList();
        if (publicIps.isEmpty()) {
            throw new IllegalStateException("Host " + normalized + " has no public IPv4 address");
        }

        // One IPinfo call per analysis: hosts behind a CDN have many IPs, usually from the same company
        String ip = publicIps.getFirst();
        IpInfoResponse info = JSON.readValue(client.fetch(ip), IpInfoResponse.class);

        return new IpInfoReport(host, ip, publicIps,
                info.asn(), info.asName(), info.asDomain(), info.countryCode(), info.country());
    }

    // Only the fields we use from the IPinfo Lite answer. 
    // JSON uses snake_case, Java uses camelCase.
    @JsonIgnoreProperties(ignoreUnknown = true)
    record IpInfoResponse(
            String asn,
            @JsonProperty("as_name") String asName,
            @JsonProperty("as_domain") String asDomain,
            @JsonProperty("country_code") String countryCode,
            String country
    ) {
    }
}