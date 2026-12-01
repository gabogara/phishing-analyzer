package com.gabriel.phishingagent.tool;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class HostRulesTest {

    @Test
    void recognizesPublicIpv4Addresses() {
        assertThat(HostRules.isPublicIpv4("8.8.8.8")).isTrue();
        assertThat(HostRules.isPublicIpv4("104.21.5.10")).isTrue();

        assertThat(HostRules.isPublicIpv4("10.1.2.3")).isFalse();      // private
        assertThat(HostRules.isPublicIpv4("172.16.0.1")).isFalse();    // private
        assertThat(HostRules.isPublicIpv4("192.168.1.1")).isFalse();   // private
        assertThat(HostRules.isPublicIpv4("127.0.0.1")).isFalse();     // loopback
        assertThat(HostRules.isPublicIpv4("169.254.1.1")).isFalse();   // link-local
        assertThat(HostRules.isPublicIpv4("100.64.0.1")).isFalse();    // carrier NAT
        assertThat(HostRules.isPublicIpv4("0.0.0.0")).isFalse();
        assertThat(HostRules.isPublicIpv4("224.0.0.1")).isFalse();     // multicast
        assertThat(HostRules.isPublicIpv4("255.255.255.255")).isFalse();
        assertThat(HostRules.isPublicIpv4("999.1.1.1")).isFalse();     // not an IP
        assertThat(HostRules.isPublicIpv4("paypal.com")).isFalse();
    }

    @Test
    void recognizesRealDomainNames() {
        assertThat(HostRules.isDomainName("paypal.com")).isTrue();
        assertThat(HostRules.isDomainName("Login.PayPa1.com.")).isTrue(); // case and final dot are normalized

        assertThat(HostRules.isDomainName(null)).isFalse();
        assertThat(HostRules.isDomainName("8.8.8.8")).isFalse();
        assertThat(HostRules.isDomainName("[2001:db8::1]")).isFalse();
        assertThat(HostRules.isDomainName("paypa1-secure.example")).isFalse();
        assertThat(HostRules.isDomainName("localhost")).isFalse();
        assertThat(HostRules.isDomainName("bad host.com")).isFalse();
    }
}