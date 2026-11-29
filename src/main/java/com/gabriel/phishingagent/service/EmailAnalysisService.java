package com.gabriel.phishingagent.service;

import com.gabriel.phishingagent.dto.AnalysisDetailResponse;
import com.gabriel.phishingagent.dto.FindingsReport;
import com.gabriel.phishingagent.entity.Analysis;
import com.gabriel.phishingagent.entity.AnalysisStatus;
import com.gabriel.phishingagent.entity.Coverage;
import com.gabriel.phishingagent.entity.RiskLevel;
import com.gabriel.phishingagent.exception.ErrorMessages;
import com.gabriel.phishingagent.repository.AnalysisRepository;
import com.gabriel.phishingagent.risk.CheckStatus;
import com.gabriel.phishingagent.risk.Finding;
import com.gabriel.phishingagent.risk.RequiredCheck;
import com.gabriel.phishingagent.risk.RiskAssessment;
import com.gabriel.phishingagent.risk.RiskPolicy;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import tools.jackson.databind.json.JsonMapper;

import java.time.Instant;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;

/*
 Orchestrates the analysis of one .eml file:
 validate and parse -> create the analysis -> run the required checks -> RiskPolicy decides -> save.
 Not @Transactional on purpose: each step is saved as soon as it finishes.
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class EmailAnalysisService {

    // Own mapper (Jackson 3), as agreed: no Jackson 2 ObjectMapper bean is injected
    private static final JsonMapper JSON = JsonMapper.builder().build();

    private final EmlParser emlParser;
    private final AnalysisRepository analysisRepository;
    private final RiskPolicy riskPolicy;
    private final AnalysisQueryService analysisQueryService;

    public AnalysisDetailResponse analyze(String filename, byte[] content) {
        // 1. Invalid files are rejected here with 400, before any analysis exists
        ParsedEmail email = emlParser.parse(filename, content);

        // 2. The analysis starts as RUNNING, so every tool call can reference its id
        Analysis analysis = new Analysis();
        analysis.setSha256(email.sha256());
        analysis.setSubject(email.subject());
        analysis.setRulesVersion(RiskPolicy.RULES_VERSION);
        analysis = analysisRepository.save(analysis);

        try {
            List<Finding> findings = new ArrayList<>();
            Map<RequiredCheck, CheckStatus> checkStatuses = new EnumMap<>(RequiredCheck.class);

            // 3. Required checks (phases E2 to F4) will run here through ToolCallLog.
            //    None runs yet, so RiskPolicy counts all six as failed: INCONCLUSIVE, PARTIAL.

            // 4. RiskPolicy decides
            RiskAssessment assessment = riskPolicy.assess(findings, checkStatuses);
            complete(analysis, findings, assessment);
        } catch (Exception ex) {
            log.error("Analysis {} failed", analysis.getId(), ex);
            fail(analysis, ex);
        }

        return analysisQueryService.getDetail(analysis.getId());
    }

    private void complete(Analysis analysis, List<Finding> findings, RiskAssessment assessment) {
        analysis.setStatus(AnalysisStatus.COMPLETED);
        analysis.setRiskScore(assessment.riskScore());
        analysis.setRiskLevel(assessment.riskLevel());
        analysis.setCoverage(assessment.coverage());
        analysis.setFindings(JSON.writeValueAsString(FindingsReport.from(findings, assessment)));
        analysis.setSummary(summaryFor(assessment));
        analysis.setCompletedAt(Instant.now());
        analysisRepository.save(analysis);
    }

    private void fail(Analysis analysis, Exception ex) {
        analysis.setStatus(AnalysisStatus.FAILED);
        analysis.setRiskScore(null);
        analysis.setRiskLevel(null);
        analysis.setCoverage(null);
        analysis.setError(ErrorMessages.describe(ex));
        analysis.setCompletedAt(Instant.now());
        analysisRepository.save(analysis);
    }

    /** Deterministic summary written by Java. The AI explanation is added below it in phase G. */
    static String summaryFor(RiskAssessment assessment) {
        String failed = String.join(", ", assessment.failedChecks());

        String text = switch (assessment.riskLevel()) {
            case INCONCLUSIVE -> "The risk could not be determined: a critical check did not complete ("
                    + failed + ").";
            case LOW -> "No risk signals were found with the available information. "
                    + "LOW risk does not mean the email is safe.";
            case MEDIUM, HIGH -> "Risk " + assessment.riskLevel() + " (" + assessment.riskScore() + " points): "
                    + assessment.systemPoints() + " from Java checks, " + assessment.aiPoints() + " from the AI"
                    + (assessment.floorApplied() ? ", raised to the minimum for a malicious reputation." : ".");
        };

        if (assessment.coverage() == Coverage.PARTIAL && assessment.riskLevel() != RiskLevel.INCONCLUSIVE) {
            text += " Some information was missing: " + failed + ".";
        }
        return text;
    }
}