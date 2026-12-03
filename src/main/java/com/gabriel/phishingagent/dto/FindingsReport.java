package com.gabriel.phishingagent.dto;

import com.gabriel.phishingagent.ai.DiscardedFinding;
import com.gabriel.phishingagent.risk.Finding;
import com.gabriel.phishingagent.risk.RiskAssessment;

import java.util.List;

/*
 The JSON stored in analysis.findings: the interpretation layer.
 Every finding is kept here (even repeated codes); deduplication only happens inside the score.
 Discarded AI findings are kept too, with their reason: proof that the AI does not have the last word.
 */
public record FindingsReport(
        List<FindingEntry> valid,
        List<DiscardedFinding> discarded,
        List<String> limitations,
        List<String> notApplicable,
        int systemPoints,
        int aiPoints,
        boolean floorApplied,
        String floorReason
) {

    public record FindingEntry(
            String code,
            String source,
            int points,
            int floor,
            Long toolCallId,
            String detail,
            String quote
    ) {

        static FindingEntry from(Finding finding) {
            return new FindingEntry(
                    finding.code().name(),
                    finding.source().name(),
                    finding.code().points(),
                    finding.code().floor(),
                    finding.toolCallId(),
                    finding.detail(),
                    finding.quote());
        }
    }

    public static FindingsReport from(List<Finding> findings, List<DiscardedFinding> discarded,
                                      RiskAssessment assessment) {
        return new FindingsReport(
                findings.stream().map(finding -> FindingEntry.from(finding)).toList(),
                List.copyOf(discarded),
                assessment.failedChecks().stream()
                        .map(name -> name + ": failed or did not run")
                        .toList(),
                assessment.notApplicableChecks(),
                assessment.systemPoints(),
                assessment.aiPoints(),
                assessment.floorApplied(),
                assessment.floorReason());
    }
}