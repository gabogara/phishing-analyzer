package com.gabriel.phishingagent.service;

import com.gabriel.phishingagent.dto.AnalysisDetailResponse;
import com.gabriel.phishingagent.dto.FindingsReport;
import com.gabriel.phishingagent.entity.Analysis;
import com.gabriel.phishingagent.entity.AnalysisStatus;
import com.gabriel.phishingagent.entity.Coverage;
import com.gabriel.phishingagent.entity.InvokedBy;
import com.gabriel.phishingagent.exception.ErrorMessages;
import com.gabriel.phishingagent.repository.AnalysisRepository;
import com.gabriel.phishingagent.risk.CheckStatus;
import com.gabriel.phishingagent.risk.Finding;
import com.gabriel.phishingagent.risk.RequiredCheck;
import com.gabriel.phishingagent.risk.RiskAssessment;
import com.gabriel.phishingagent.risk.RiskPolicy;
import com.gabriel.phishingagent.tool.BodyTextExtractor;
import com.gabriel.phishingagent.tool.BodyTextReport;
import com.gabriel.phishingagent.tool.HeaderAnalyzer;
import com.gabriel.phishingagent.tool.HeaderReport;
import com.gabriel.phishingagent.tool.IpInfoLookup;
import com.gabriel.phishingagent.tool.IpInfoReport;
import com.gabriel.phishingagent.tool.LinkExtractor;
import com.gabriel.phishingagent.tool.LinkReport;
import com.gabriel.phishingagent.tool.RdapLookup;
import com.gabriel.phishingagent.tool.RdapReport;
import com.gabriel.phishingagent.tool.ReputationLookup;
import com.gabriel.phishingagent.tool.ReputationReport;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import tools.jackson.databind.json.JsonMapper;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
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

    // Our own Jackson 3 mapper to turn findings into JSON text.
    // Spring Boot 4 uses Jackson 3 (package tools.jackson); 
    // the old Jackson 2 ObjectMapper is not available as a bean.
    private static final JsonMapper JSON = JsonMapper.builder().build();

    private final EmlParser emlParser;
    private final AnalysisRepository analysisRepository;
    private final RiskPolicy riskPolicy;
    private final AnalysisQueryService analysisQueryService;
    private final ToolCallLog toolCallLog;
    private final HeaderAnalyzer headerAnalyzer;
    private final LinkExtractor linkExtractor;
    private final BodyTextExtractor bodyTextExtractor;
    private final RdapLookup rdapLookup;
    private final IpInfoLookup ipInfoLookup;
    private final ReputationLookup reputationLookup;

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

            // 3. Required checks, each one through ToolCallLog
            ToolRun<HeaderReport> headers = toolCallLog.runJson(analysis.getId(),
                    RequiredCheck.HEADER_ANALYSIS.toolName(), InvokedBy.SYSTEM, null,
                    () -> headerAnalyzer.analyze(email.message()));
            checkStatuses.put(RequiredCheck.HEADER_ANALYSIS, statusOf(headers));
            if (headers.succeeded()) {
                findings.addAll(headerAnalyzer.findings(headers.value(), headers.call().toolCallId()));
            }

            ToolRun<LinkReport> links = toolCallLog.runJson(analysis.getId(),
                    RequiredCheck.EXTRACT_LINKS.toolName(), InvokedBy.SYSTEM, null,
                    () -> linkExtractor.analyze(email.message()));
            checkStatuses.put(RequiredCheck.EXTRACT_LINKS, statusOf(links));
            if (links.succeeded()) {
                findings.addAll(linkExtractor.findings(links.value(), links.call().toolCallId()));
            }

            ToolRun<BodyTextReport> body = toolCallLog.runJson(analysis.getId(),
                    RequiredCheck.BODY_TEXT.toolName(), InvokedBy.SYSTEM, null,
                    () -> bodyTextExtractor.analyze(email.message(), email.subject()));
            checkStatuses.put(RequiredCheck.BODY_TEXT, statusOf(body));

            if (links.succeeded()) {
                String targetHost = links.value().mostSuspiciousHost();
                if (rdapLookup.appliesTo(targetHost)) {
                    ToolRun<RdapReport> rdap = toolCallLog.runJson(analysis.getId(),
                            RequiredCheck.RDAP_LOOKUP.toolName(), InvokedBy.SYSTEM, targetHost,
                            () -> rdapLookup.lookup(targetHost));
                    checkStatuses.put(RequiredCheck.RDAP_LOOKUP, statusOf(rdap));
                    if (rdap.succeeded()) {
                        findings.addAll(rdapLookup.findings(rdap.value(), rdap.call().toolCallId()));
                    }
                } else {
                    checkStatuses.put(RequiredCheck.RDAP_LOOKUP, CheckStatus.NOT_APPLICABLE);
                }

                if (ipInfoLookup.appliesTo(targetHost)) {
                    ToolRun<IpInfoReport> ipInfo = toolCallLog.runJson(analysis.getId(),
                            RequiredCheck.IP_INFO.toolName(), InvokedBy.SYSTEM, targetHost,
                            () -> ipInfoLookup.lookup(targetHost));
                    checkStatuses.put(RequiredCheck.IP_INFO, statusOf(ipInfo));
                    // ipInfo produces no findings: it is context for the AI and evidence for the reader
                } else {
                    checkStatuses.put(RequiredCheck.IP_INFO, CheckStatus.NOT_APPLICABLE);
                }

                if (reputationLookup.appliesTo(targetHost)) {
                    ToolRun<ReputationReport> reputation = toolCallLog.runJson(analysis.getId(),
                            RequiredCheck.REPUTATION.toolName(), InvokedBy.SYSTEM, targetHost,
                            () -> reputationLookup.lookup(targetHost));
                    checkStatuses.put(RequiredCheck.REPUTATION, statusOf(reputation));
                    if (reputation.succeeded()) {
                        findings.addAll(reputationLookup.findings(reputation.value(), reputation.call().toolCallId()));
                    }
                } else {
                    checkStatuses.put(RequiredCheck.REPUTATION, CheckStatus.NOT_APPLICABLE);
                }
            }

            // 4. RiskPolicy decides
            RiskAssessment assessment = riskPolicy.assess(findings, checkStatuses);
            complete(analysis, findings, assessment);
        } catch (Exception ex) {
            log.error("Analysis {} failed", analysis.getId(), ex);
            fail(analysis, ex);
        }

        return analysisQueryService.getDetail(analysis.getId());
    }

    private static CheckStatus statusOf(ToolRun<?> run) {
        return run.succeeded() ? CheckStatus.SUCCEEDED : CheckStatus.FAILED;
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

    /* Deterministic summary written by Java. The AI explanation will be added below it: pending to do. */
    static String summaryFor(RiskAssessment assessment) {
        String text = switch (assessment.riskLevel()) {
            case INCONCLUSIVE -> "The risk could not be determined: a critical check did not complete ("
                    + String.join(", ", criticalFailedChecks(assessment)) + ").";
            case LOW -> "No risk signals were found with the available information. "
                    + "LOW risk does not mean the email is safe.";
            case MEDIUM, HIGH -> "Risk " + assessment.riskLevel() + " (" + assessment.riskScore() + " points): "
                    + assessment.systemPoints() + " from Java checks, " + assessment.aiPoints() + " from the AI"
                    + (assessment.floorApplied() ? ", raised to the minimum for a malicious reputation." : ".");
        };

        if (assessment.coverage() == Coverage.PARTIAL) {
            text += " Missing information: " + String.join(", ", assessment.failedChecks()) + ".";
        }
        return text;
    }

    private static List<String> criticalFailedChecks(RiskAssessment assessment) {
        return Arrays.stream(RequiredCheck.values())
                .filter(check -> check.critical())
                .map(check -> check.toolName())
                .filter(toolName -> assessment.failedChecks().contains(toolName))
                .toList();
    }
}