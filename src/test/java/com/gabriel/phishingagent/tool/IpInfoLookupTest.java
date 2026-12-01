package com.gabriel.phishingagent.tool;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

class IpInfoLookupTest {

    private final DnsResolver dns = mock(DnsResolver.class);
    private final IpInfoClient client = mock(IpInfoClient.class);
    private final IpInfoLookup lookup = new IpInfoLookup(dns, client);

    @Test
    void resolvesDomainAndReadsCountryAndHostingCompany() {
        when(dns.resolveIpv4("login.paypa1-secure.com")).thenReturn(List.of("104.21.5.10"));
        when(client.fetch("104.21.5.10")).thenReturn(ipInfo("104.21.5.10"));

        IpInfoReport report = lookup.lookup("login.paypa1-secure.com");

        assertThat(report.ip()).isEqualTo("104.21.5.10");
        assertThat(report.asn()).isEqualTo("AS13335");
        assertThat(report.asName()).isEqualTo("Cloudflare, Inc.");
        assertThat(report.asDomain()).isEqualTo("cloudflare.com");
        assertThat(report.countryCode()).isEqualTo("US");
        assertThat(report.country()).isEqualTo("United States");
    }

    @Test
    void ipHostIsLookedUpWithoutDns() {
        when(client.fetch("45.33.12.8")).thenReturn(ipInfo("45.33.12.8"));

        IpInfoReport report = lookup.lookup("45.33.12.8");

        assertThat(report.ip()).isEqualTo("45.33.12.8");
        verifyNoInteractions(dns);
    }

    @Test
    void privateAddressesAreSkipped() {
        when(dns.resolveIpv4("mixed.com")).thenReturn(List.of("10.0.0.5", "127.0.0.1", "104.21.5.10"));
        when(client.fetch("104.21.5.10")).thenReturn(ipInfo("104.21.5.10"));

        IpInfoReport report = lookup.lookup("mixed.com");

        assertThat(report.ip()).isEqualTo("104.21.5.10");
        assertThat(report.resolvedIps()).containsExactly("104.21.5.10");
    }

    @Test
    void hostWithoutPublicAddressIsAnError() {
        when(dns.resolveIpv4("internal.com")).thenReturn(List.of("10.0.0.5"));

        assertThatThrownBy(() -> lookup.lookup("internal.com"))
                .hasMessageContaining("no public IPv4");
        verifyNoInteractions(client); // nothing to ask IPinfo about
    }

    @Test
    void keepsAtMostFiveAddressesAndAsksOnlyAboutTheFirst() {
        when(dns.resolveIpv4("cdn.com")).thenReturn(List.of(
                "104.21.0.1", "104.21.0.2", "104.21.0.3", "104.21.0.4",
                "104.21.0.5", "104.21.0.6", "104.21.0.7"));
        when(client.fetch("104.21.0.1")).thenReturn(ipInfo("104.21.0.1"));

        IpInfoReport report = lookup.lookup("cdn.com");

        assertThat(report.resolvedIps()).hasSize(IpInfoLookup.MAX_RESOLVED_IPS);
        verify(client).fetch("104.21.0.1");
    }

    @Test
    void appliesToDomainsAndPublicIpsOnly() {
        assertThat(lookup.appliesTo("paypal.com")).isTrue();
        assertThat(lookup.appliesTo("45.33.12.8")).isTrue();

        assertThat(lookup.appliesTo(null)).isFalse();
        assertThat(lookup.appliesTo("192.168.1.10")).isFalse();
        assertThat(lookup.appliesTo("[2001:db8::1]")).isFalse();
        assertThat(lookup.appliesTo("paypa1-secure.example")).isFalse();
    }

    /* A real-looking IPinfo Lite answer, including fields we ignore (continent). */
    private static String ipInfo(String ip) {
        return """
                {
                  "ip": "%s",
                  "asn": "AS13335",
                  "as_name": "Cloudflare, Inc.",
                  "as_domain": "cloudflare.com",
                  "country_code": "US",
                  "country": "United States",
                  "continent_code": "NA",
                  "continent": "North America"
                }
                """.formatted(ip);
    }
}