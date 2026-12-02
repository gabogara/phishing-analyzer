package com.gabriel.phishingagent.ai;

import com.gabriel.phishingagent.entity.ToolCall;
import com.gabriel.phishingagent.risk.Finding;
import com.gabriel.phishingagent.risk.FindingCode;
import com.gabriel.phishingagent.risk.FindingSource;
import org.springframework.stereotype.Component;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.json.JsonMapper;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/*
 Java checking the AI. An AI finding is accepted only if its code belongs to the AI,
 it cites a successful tool call of this analysis, and its quote really appears in that tool call's output.
 It decides whether a finding is trustworthy; RiskPolicy decides how much it weighs.
 */
@Component
public class AiFindingValidator {

    static final int MAX_CANDIDATES = 10;
    static final int MIN_QUOTE_LENGTH = 8;
    static final int MAX_TEXT_LENGTH = 300;

    private static final JsonMapper JSON = JsonMapper.builder().build();

    /*
     candidates: what the AI proposed (may be null or contain nulls).
     toolCalls: the tool calls of THIS analysis, from the database.
     */
    public ValidationResult validate(List<AiFindingCandidate> candidates, List<ToolCall> toolCalls) {
        Set<Long> knownIds = new HashSet<>();
        Map<Long, String> evidence = new HashMap<>();
        for (ToolCall call : toolCalls) {
            knownIds.add(call.getId());
            if (Boolean.TRUE.equals(call.getSuccess()) && call.getOutput() != null) {
                evidence.put(call.getId(), searchableText(call.getOutput()));
            }
        }

        List<Finding> accepted = new ArrayList<>();
        List<DiscardedFinding> discarded = new ArrayList<>();
        List<AiFindingCandidate> safeCandidates = candidates == null ? List.of() : candidates;

        for (int i = 0; i < safeCandidates.size(); i++) {
            AiFindingCandidate candidate = safeCandidates.get(i);
            if (candidate == null) {
                continue;
            }
            Optional<DiscardReason> reason = i >= MAX_CANDIDATES
                    ? Optional.of(DiscardReason.TOO_MANY_FINDINGS)
                    : check(candidate, knownIds, evidence);

            if (reason.isPresent()) {
                discarded.add(new DiscardedFinding(shorten(candidate.code()), candidate.toolCallId(),
                        shorten(candidate.quote()), reason.get()));
            } else {
                FindingCode code = parseCode(candidate.code()).orElseThrow();
                accepted.add(Finding.ai(code, candidate.toolCallId(), shorten(candidate.quote())));
            }
        }
        return new ValidationResult(List.copyOf(accepted), List.copyOf(discarded));
    }

    /* The rules, in order. The first one that fails is the reason. */
    private Optional<DiscardReason> check(AiFindingCandidate candidate, Set<Long> knownIds, Map<Long, String> evidence) {
        Optional<FindingCode> code = parseCode(candidate.code());
        if (code.isEmpty()) {
            return Optional.of(DiscardReason.UNKNOWN_CODE);
        }
        if (code.get().source() != FindingSource.AI) {
            return Optional.of(DiscardReason.NOT_AN_AI_CODE);
        }
        if (candidate.toolCallId() == null || !knownIds.contains(candidate.toolCallId())) {
            return Optional.of(DiscardReason.UNKNOWN_TOOL_CALL);
        }
        if (!evidence.containsKey(candidate.toolCallId())) {
            return Optional.of(DiscardReason.NO_EVIDENCE);
        }
        String quote = normalize(candidate.quote());
        if (quote.length() < MIN_QUOTE_LENGTH) {
            return Optional.of(DiscardReason.QUOTE_TOO_SHORT);
        }
        if (!evidence.get(candidate.toolCallId()).contains(quote)) {
            return Optional.of(DiscardReason.QUOTE_NOT_FOUND);
        }
        return Optional.empty();
    }

    /* "credential_request " → CREDENTIAL_REQUEST. Unknown names give empty, never an exception. */
    private static Optional<FindingCode> parseCode(String value) {
        if (value == null) {
            return Optional.empty();
        }
        String name = value.strip().toUpperCase(Locale.ROOT);
        return Arrays.stream(FindingCode.values())
                .filter(code -> code.name().equals(name))
                .findFirst();
    }

    /*
     The text values of a tool call output, normalized. Field names are ignored:
     the AI must quote the email, not our JSON keys.
     */
    static String searchableText(String output) {
        StringBuilder text = new StringBuilder();
        try {
            collectStrings(JSON.readValue(output, Object.class), text);
        } catch (JacksonException ex) {
            text.append(output); // not JSON: search the raw text
        }
        return normalize(text.toString());
    }

    /* Walks the parsed JSON: maps and lists are opened, strings are kept, numbers and booleans are skipped. */
    private static void collectStrings(Object node, StringBuilder text) {
        if (node instanceof String value) {
            text.append(value).append(' ');
        } else if (node instanceof Map<?, ?> map) {
            map.values().forEach(child -> collectStrings(child, text));
        } else if (node instanceof List<?> list) {
            list.forEach(child -> collectStrings(child, text));
        }
    }

    /* Tolerates line breaks, repeated spaces and case. Never different words. */
    static String normalize(String value) {
        if (value == null) {
            return "";
        }
        return value.replaceAll("\\s+", " ").strip().toLowerCase(Locale.ROOT);
    }

    private static String shorten(String value) {
        if (value == null) {
            return null;
        }
        String clean = value.strip();
        return clean.length() <= MAX_TEXT_LENGTH ? clean : clean.substring(0, MAX_TEXT_LENGTH);
    }
}