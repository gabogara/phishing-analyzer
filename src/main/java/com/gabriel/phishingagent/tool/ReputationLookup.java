package com.gabriel.phishingagent.tool;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;
import com.gabriel.phishingagent.risk.Finding;
import com.gabriel.phishingagent.risk.FindingCode;
import com.gabriel.phishingagent.risk.RequiredCheck;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;
import tools.jackson.databind.json.JsonMapper;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

/*
 Critical check reputation: 
 has the most suspicious host already been reported as malicious?
 Two or more engines flagging it produce MALICIOUS_REPUTATION, 
 which sets a floor of 70 (HIGH).
 */
@Component
@RequiredArgsConstructor
public class ReputationLookup implements DomainCheck<ReputationReport> {

    static final String SOURCE = "VirusTotal";
    // One engine alone is often a false positive; 
    // with a floor of 70 that would be too costly
    static final int MIN_MALICIOUS_ENGINES = 2;

    private static final JsonMapper JSON = JsonMapper.builder().build();

    private final VirusTotalClient client;

    @Override
    public RequiredCheck requiredCheck() {
        return RequiredCheck.REPUTATION;
    }

    /* False means NOT_APPLICABLE: there is no public domain or IP to ask about. */
    @Override
    public boolean appliesTo(String host) {
        if (HostRules.isIpv4Literal(host)) {
            return HostRules.isPublicIpv4(HostRules.normalize(host));
        }
        return HostRules.isDomainName(host);
    }

    @Override
    public ReputationReport lookup(String host) {
        String id = HostRules.normalize(host);
        String collection = HostRules.isIpv4Literal(id) ? VirusTotalClient.IP_ADDRESSES : VirusTotalClient.DOMAINS;

        Optional<String> body = client.fetch(collection, id);
        if (body.isEmpty()) {
            // VirusTotal has never seen it: nobody has reported it. A valid answer, not an error.
            return new ReputationReport(host, SOURCE, false, 0, 0, 0, 0, 0, null, null);
        }

        VtAttributes attributes = Optional.ofNullable(JSON.readValue(body.get(), VtResponse.class).data())
                .map(data -> data.attributes())
                .orElseThrow(() -> new IllegalStateException("VirusTotal answer for " + id + " has no data"));
        VtStats stats = Optional.ofNullable(attributes.lastAnalysisStats())
                .orElseThrow(() -> new IllegalStateException("VirusTotal answer for " + id + " has no analysis stats"));

        int total = stats.malicious() + stats.suspicious() + stats.harmless() + stats.undetected() + stats.timeout();
        String lastAnalysis = attributes.lastAnalysisDate() == null
                ? null
                : Instant.ofEpochSecond(attributes.lastAnalysisDate()).toString();

        return new ReputationReport(host, SOURCE, true,
                stats.malicious(), stats.suspicious(), stats.harmless(), stats.undetected(),
                total, lastAnalysis, attributes.reputation());
    }

    @Override
    public List<Finding> findings(ReputationReport report, Long toolCallId) {
        if (report.malicious() < MIN_MALICIOUS_ENGINES) {
            return List.of();
        }
        String detail = report.source() + ": " + report.malicious() + " of " + report.totalEngines()
                + " security vendors flag " + HostRules.normalize(report.host()) + " as malicious";
        return List.of(Finding.system(FindingCode.MALICIOUS_REPUTATION, toolCallId, detail));
    }

    // Only the fields we use. The real answer is much bigger (categories, whois, certificates...).
    @JsonIgnoreProperties(ignoreUnknown = true)
    record VtResponse(VtData data) {
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    record VtData(VtAttributes attributes) {
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    record VtAttributes(
            @JsonProperty("last_analysis_stats") VtStats lastAnalysisStats,
            @JsonProperty("last_analysis_date") Long lastAnalysisDate,
            Integer reputation
    ) {
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    record VtStats(int harmless, int malicious, int suspicious, int undetected, int timeout) {
    }
}