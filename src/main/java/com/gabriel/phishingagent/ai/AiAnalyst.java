package com.gabriel.phishingagent.ai;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.gabriel.phishingagent.entity.ToolCall;
import com.gabriel.phishingagent.risk.Finding;
import com.gabriel.phishingagent.risk.RiskAssessment;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;
import tools.jackson.databind.json.JsonMapper;

import java.util.List;

/*
 Asks Claude to interpret the evidence and turns its answer into an AiReview.
 Any problem (timeout, API error, invalid JSON) is an exception: the caller keeps the Java decision.
 */
@Component
@RequiredArgsConstructor
public class AiAnalyst {

    static final int MAX_EXPLANATION_LENGTH = 800;

    private static final JsonMapper JSON = JsonMapper.builder().build();

    private final ClaudeClient claude;

    public AiReview review(RiskAssessment base, List<Finding> javaFindings, List<ToolCall> toolCalls) {
        String answer = claude.complete(AiPrompt.SYSTEM, AiPrompt.userMessage(base, javaFindings, toolCalls));
        AiResponse response = parse(answer);
        List<AiFindingCandidate> findings = response.findings() == null ? List.of() : response.findings();
        return new AiReview(findings, cleanExplanation(response.explanation()), claude.modelName());
    }

    /*
     Models sometimes wrap JSON in ```json ... ``` or add a sentence:
     we keep from the first { to the last }.
     */
    static AiResponse parse(String answer) {
        if (answer == null || answer.isBlank()) {
            throw new IllegalStateException("The AI returned an empty answer");
        }
        int start = answer.indexOf('{');
        int end = answer.lastIndexOf('}');
        if (start < 0 || end <= start) {
            throw new IllegalStateException("The AI answer is not a JSON object");
        }
        return JSON.readValue(answer.substring(start, end + 1), AiResponse.class);
    }

    static String cleanExplanation(String explanation) {
        if (explanation == null) {
            return "";
        }
        String clean = explanation.replaceAll("\\s+", " ").strip();
        return clean.length() <= MAX_EXPLANATION_LENGTH ? clean : clean.substring(0, MAX_EXPLANATION_LENGTH) + " [...]";
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    record AiResponse(List<AiFindingCandidate> findings, String explanation) {
    }
}