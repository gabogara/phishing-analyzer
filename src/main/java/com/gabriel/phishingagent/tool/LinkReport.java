package com.gabriel.phishingagent.tool;

import java.util.List;

/*
 What extractLinks found. Stored as JSON in tool_call.output.
 An email with no links is a successful result (totalLinks = 0), not a failure.
 */
public record LinkReport(
        int totalLinks,
        List<LinkInfo> links,
        boolean truncated,
        int trackingPixels,
        String mostSuspiciousUrl,
        String mostSuspiciousHost
) {
}