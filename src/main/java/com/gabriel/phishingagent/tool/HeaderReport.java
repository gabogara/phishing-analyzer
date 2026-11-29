package com.gabriel.phishingagent.tool;

import java.util.List;

/*
 What headerAnalysis read from the email headers. Stored as JSON in tool_call.output.
 Headers are declared data, not verified: this is what the email says, not what is true.
  Authentication values are "unknown" when the Authentication-Results header is missing.
 */
public record HeaderReport(
        boolean authenticationResultsPresent,
        String spf,
        String dkim,
        String dmarc,
        String fromAddress,
        String fromDisplayName,
        String fromDomain,
        String replyToAddress,
        String replyToDomain,
        String returnPathAddress,
        String returnPathDomain,
        String messageIdDomain,
        String mailer,
        List<String> receivedPublicIps
) {
}