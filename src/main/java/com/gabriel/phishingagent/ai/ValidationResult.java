package com.gabriel.phishingagent.ai;

import com.gabriel.phishingagent.risk.Finding;

import java.util.List;

/* Accepted findings go to RiskPolicy; discarded ones are only shown. */
public record ValidationResult(
        List<Finding> accepted,
        List<DiscardedFinding> discarded
) {
}