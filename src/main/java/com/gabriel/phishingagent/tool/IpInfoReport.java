package com.gabriel.phishingagent.tool;

import java.util.List;

/*
 Result of the ipInfo check, stored as JSON in tool_call.output.
 Context only: it produces no findings. 
 Hosting country or company alone does not prove fraud.
 host: the host taken from the email.
 ip: the address that was looked up (the first public one).
 resolvedIps: public IPv4 addresses of the host, at most 5.
 asn: network number, e.g. "AS13335".
 asName: company that controls the network, e.g. "Cloudflare, Inc.".
 asDomain: that company's domain, e.g. "cloudflare.com".
 countryCode: ISO country code, e.g. "US".
 country: country name, e.g. "United States".
 */
public record IpInfoReport(
        String host,
        String ip,
        List<String> resolvedIps,
        String asn,
        String asName,
        String asDomain,
        String countryCode,
        String country
) {
}