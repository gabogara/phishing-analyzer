package com.gabriel.phishingagent.ai;

/* A rejected AI finding. Kept and shown: proof that the AI does not have the last word. */
public record DiscardedFinding(
        String code,
        Long toolCallId,
        String quote,
        DiscardReason reason
) {
}