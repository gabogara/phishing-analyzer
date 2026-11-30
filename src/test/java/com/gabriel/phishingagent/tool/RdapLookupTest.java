package com.gabriel.phishingagent.tool;

import com.gabriel.phishingagent.risk.Finding;
import com.gabriel.phishingagent.risk.FindingCode;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class RdapLookupTest {

    // "Today" for every test: 2026-11-29 at 10:00 UTC
    private static final Clock NOW = Clock.fixed(Instant.parse("2026-11-29T10:00:00Z"), ZoneOffset.UTC);

    private final RdapClient client = mock(RdapClient.class);
    private final RdapLookup lookup = new RdapLookup(client, NOW);

    @Test
    void youngDomainProducesFinding() {
        when(client.fetchDomain("paypa1-secure.com")).thenReturn(Optional.of(rdap("2026-11-19T10:00:00Z")));

        RdapReport report = lookup.lookup("paypa1-secure.com");
        List<Finding> findings = lookup.findings(report, 7L);

        assertThat(report.ageDays()).isEqualTo(10);
        assertThat(findings).extracting(finding -> finding.code()).containsExactly(FindingCode.YOUNG_DOMAIN);
        assertThat(findings.getFirst().detail()).contains("10 days").contains("2026-11-19");
    }

    @Test
    void oldDomainProducesNoFinding() {
        when(client.fetchDomain("paypal.com")).thenReturn(Optional.of(rdap("1999-07-15T04:00:00Z")));

        RdapReport report = lookup.lookup("paypal.com");

        assertThat(report.ageDays()).isGreaterThan(9_000);
        assertThat(lookup.findings(report, 7L)).isEmpty();
    }

    @Test
    void triesLongerDomainWhenShorterIsNotFound() {
        // "co.uk" is not a registered domain: the registry answers 404 (empty)
        when(client.fetchDomain("co.uk")).thenReturn(Optional.empty());
        when(client.fetchDomain("fake-bank.co.uk")).thenReturn(Optional.of(rdap("2026-11-01T00:00:00Z")));

        RdapReport report = lookup.lookup("login.fake-bank.co.uk");

        assertThat(report.domain()).isEqualTo("fake-bank.co.uk");
        assertThat(report.host()).isEqualTo("login.fake-bank.co.uk");
        var order = inOrder(client);
        order.verify(client).fetchDomain("co.uk");
        order.verify(client).fetchDomain("fake-bank.co.uk");
    }

    @Test
    void candidatesGoFromShortestToLongestWithALimit() {
        assertThat(RdapLookup.candidates("a.b.c.paypa1.com"))
                .containsExactly("paypa1.com", "c.paypa1.com", "b.c.paypa1.com");
    }

    @Test
    void domainNotFoundAnywhereIsAnError() {
        // The mock answers Optional.empty() for every call that was not stubbed
        assertThatThrownBy(() -> lookup.lookup("unknown-domain.com"))
                .hasMessageContaining("No RDAP record found");
    }

    @Test
    void recordWithoutRegistrationDateIsAnError() {
        when(client.fetchDomain("odd.com")).thenReturn(Optional.of("""
                {"objectClassName":"domain","ldhName":"odd.com","events":[]}
                """));

        assertThatThrownBy(() -> lookup.lookup("odd.com"))
                .hasMessageContaining("no registration date");
    }

    @Test
    void appliesOnlyToRealRegisteredDomains() {
        assertThat(lookup.appliesTo("paypal.com")).isTrue();
        assertThat(lookup.appliesTo("login.paypa1.com")).isTrue();

        assertThat(lookup.appliesTo(null)).isFalse();
        assertThat(lookup.appliesTo("192.168.1.10")).isFalse();
        assertThat(lookup.appliesTo("[2001:db8::1]")).isFalse();
        assertThat(lookup.appliesTo("paypa1-secure.example")).isFalse();
        assertThat(lookup.appliesTo("localhost")).isFalse();
    }

    /* A minimal RDAP answer, with the fields a real registry sends that matter to us. */
    private static String rdap(String registrationDate) {
        return """
                {
                  "objectClassName": "domain",
                  "ldhName": "example-domain.com",
                  "status": ["active"],
                  "events": [
                    {"eventAction": "registration", "eventDate": "%s"},
                    {"eventAction": "expiration", "eventDate": "2030-01-01T00:00:00Z"}
                  ]
                }
                """.formatted(registrationDate);
    }
}