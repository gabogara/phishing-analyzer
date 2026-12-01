package com.gabriel.phishingagent.ai;

/*
 A finding as the AI proposes it, before any validation. Untrusted: every field may be wrong or missing.
 There is no free-text explanation on purpose: only the quote can be checked against the evidence.
 */
public record AiFindingCandidate(
        String code,
        Long toolCallId,
        String quote
) {
}
