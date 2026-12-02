package com.gabriel.phishingagent.ai;

import java.util.List;

/*
 What the AI answered, already parsed. Still untrusted: the findings go through AiFindingValidator,
 and the explanation is shown as interpretation, never as evidence.
 */
public record AiReview(
        List<AiFindingCandidate> findings,
        String explanation,
        String model
) {
}