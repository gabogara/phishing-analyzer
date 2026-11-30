package com.gabriel.phishingagent.tool;

/*
 Result of the rdapLookup check, stored as JSON in tool_call.output.
 host: the host taken from the email.
 domain: the domain the registry answered for (may be shorter than host).
 registeredAt: registration date in ISO-8601, as reported by the registry.
 ageDays: whole days between registration and the analysis.
 */
public record RdapReport(
        String host,
        String domain,
        String registeredAt,
        long ageDays
) {
}