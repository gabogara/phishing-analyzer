package com.gabriel.phishingagent.tool;

import com.gabriel.phishingagent.risk.Finding;
import com.gabriel.phishingagent.risk.FindingCode;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class ReputationLookupTest {

    private final VirusTotalClient client = mock(VirusTotalClient.class);
    private final ReputationLookup lookup = new ReputationLookup(client);

    @Test
    void domainFlaggedByManyEnginesProducesFinding() {
        when(client.fetch("domains", "paypa1-secure.com")).thenReturn(Optional.of(virusTotal(14, 2)));

        ReputationReport report = lookup.lookup("paypa1-secure.com");
        List<Finding> findings = lookup.findings(report, 9L);

        assertThat(report.known()).isTrue();
        assertThat(report.malicious()).isEqualTo(14);
        assertThat(report.totalEngines()).isEqualTo(94);
        assertThat(report.lastAnalysisDate()).isEqualTo("2025-11-30T00:00:00Z");
        assertThat(findings).extracting(finding -> finding.code()).containsExactly(FindingCode.MALICIOUS_REPUTATION);
        assertThat(findings.getFirst().detail()).contains("14 of 94");
    }

    @Test
    void singleEngineIsNotEnough() {
        when(client.fetch("domains", "shop.com")).thenReturn(Optional.of(virusTotal(1, 0)));

        ReputationReport report = lookup.lookup("shop.com");

        assertThat(report.malicious()).isEqualTo(1);           // still shown to the reader
        assertThat(lookup.findings(report, 9L)).isEmpty();     // but not scored
    }

    @Test
    void unknownDomainIsAValidAnswerWithoutFindings() {
        // The mock answers Optional.empty() for calls that were not stubbed: like an HTTP 404
        ReputationReport report = lookup.lookup("brand-new-domain.com");

        assertThat(report.known()).isFalse();
        assertThat(report.malicious()).isZero();
        assertThat(lookup.findings(report, 9L)).isEmpty();
    }

    @Test
    void ipHostUsesTheIpEndpoint() {
        when(client.fetch("ip_addresses", "45.33.12.8")).thenReturn(Optional.of(virusTotal(3, 0)));

        ReputationReport report = lookup.lookup("45.33.12.8");

        assertThat(report.malicious()).isEqualTo(3);
        verify(client).fetch("ip_addresses", "45.33.12.8");
    }

    @Test
    void answerWithoutStatsIsAnError() {
        when(client.fetch("domains", "odd.com")).thenReturn(Optional.of("""
                {"data": {"id": "odd.com", "type": "domain", "attributes": {}}}
                """));

        assertThatThrownBy(() -> lookup.lookup("odd.com"))
                .hasMessageContaining("no analysis stats");
    }

    @Test
    void appliesToDomainsAndPublicIpsOnly() {
        assertThat(lookup.appliesTo("paypal.com")).isTrue();
        assertThat(lookup.appliesTo("45.33.12.8")).isTrue();

        assertThat(lookup.appliesTo(null)).isFalse();
        assertThat(lookup.appliesTo("10.0.0.5")).isFalse();
        assertThat(lookup.appliesTo("paypa1-secure.example")).isFalse();
    }

    /* A VirusTotal domain answer with the fields we read, plus some we ignore. */
    private static String virusTotal(int malicious, int suspicious) {
        int harmless = 60;
        int undetected = 94 - malicious - suspicious - harmless;
        return """
                {
                  "data": {
                    "id": "example-domain.com",
                    "type": "domain",
                    "attributes": {
                      "last_analysis_date": 1764460800,
                      "last_analysis_stats": {
                        "harmless": %d, "malicious": %d, "suspicious": %d, "undetected": %d, "timeout": 0
                      },
                      "reputation": -12,
                      "categories": {"Forcepoint ThreatSeeker": "phishing"}
                    }
                  }
                }
                """.formatted(harmless, malicious, suspicious, undetected);
    }
}