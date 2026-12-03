package com.gabriel.phishingagent.ai;

import com.gabriel.phishingagent.entity.ToolCall;
import com.gabriel.phishingagent.risk.Finding;
import com.gabriel.phishingagent.risk.FindingCode;
import com.gabriel.phishingagent.risk.FindingSource;
import com.gabriel.phishingagent.risk.RequiredCheck;
import org.springframework.stereotype.Component;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.json.JsonMapper;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/*
 Java checking the AI. An AI finding is accepted only if its code belongs to the AI, it cites a successful
 tool call of this analysis that is a valid source for that code, and its quote appears inside ONE text value
 of that tool call's output.

 What this proves: the quoted words really exist in the evidence (provenance).
 What it does NOT prove: that they mean what the AI says (semantics). "We will never ask for your password"
 can be quoted as a credential request. That risk is limited by the prompt, the 15-point AI cap,
 and floors that require a Java signal.
 */
@Component
public class AiFindingValidator {

    static final int MAX_CANDIDATES = 10;
    static final int MIN_QUOTE_LENGTH = 8;
    static final int MAX_TEXT_LENGTH = 300;

    /* Where each AI finding may take its evidence from. Codes not listed here are never accepted. */
    static final Map<FindingCode, Set<String>> ALLOWED_SOURCES = Map.of(
            FindingCode.CREDENTIAL_REQUEST, Set.of(RequiredCheck.BODY_TEXT.toolName()),
            FindingCode.PAYMENT_REQUEST, Set.of(RequiredCheck.BODY_TEXT.toolName()),
            FindingCode.BRAND_IMPERSONATION, Set.of(RequiredCheck.BODY_TEXT.toolName(),
                    RequiredCheck.HEADER_ANALYSIS.toolName()));

    private static final JsonMapper JSON = JsonMapper.builder().build();

    /*
     candidates: what the AI proposed (may be null or contain nulls).
     toolCalls: the tool calls of THIS analysis, from the database.
     */
    public ValidationResult validate(List<AiFindingCandidate> candidates, List<ToolCall> toolCalls) {
        Map<Long, ToolCall> callsById = new HashMap<>();
        Map<Long, List<String>> evidence = new HashMap<>();
        for (ToolCall call : toolCalls) {
            callsById.put(call.getId(), call);
            if (Boolean.TRUE.equals(call.getSuccess()) && call.getOutput() != null) {
                evidence.put(call.getId(), textValues(call.getOutput()));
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
                    : check(candidate, callsById, evidence);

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
    private Optional<DiscardReason> check(AiFindingCandidate candidate, Map<Long, ToolCall> callsById,
                                          Map<Long, List<String>> evidence) {
        Optional<FindingCode> code = parseCode(candidate.code());
        if (code.isEmpty()) {
            return Optional.of(DiscardReason.UNKNOWN_CODE);
        }
        if (code.get().source() != FindingSource.AI) {
            return Optional.of(DiscardReason.NOT_AN_AI_CODE);
        }
        ToolCall cited = candidate.toolCallId() == null ? null : callsById.get(candidate.toolCallId());
        if (cited == null) {
            return Optional.of(DiscardReason.UNKNOWN_TOOL_CALL);
        }
        if (!evidence.containsKey(cited.getId())) {
            return Optional.of(DiscardReason.NO_EVIDENCE);
        }
        if (!ALLOWED_SOURCES.getOrDefault(code.get(), Set.of()).contains(cited.getToolName())) {
            return Optional.of(DiscardReason.WRONG_EVIDENCE_SOURCE);
        }
        String quote = normalize(candidate.quote());
        if (quote.length() < MIN_QUOTE_LENGTH) {
            return Optional.of(DiscardReason.QUOTE_TOO_SHORT);
        }
        // Inside ONE value: a quote may not join the end of the subject with the start of the body
        if (evidence.get(cited.getId()).stream().noneMatch(value -> value.contains(quote))) {
            return Optional.of(DiscardReason.QUOTE_NOT_FOUND);
        }
        return Optional.empty();
    }

    /* "credential_request " becomes CREDENTIAL_REQUEST. Unknown names give empty, never an exception. */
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
     Every text value of a tool call output, each one normalized separately.
     Field names are ignored: the AI must quote the email, not our JSON keys.
     */
    static List<String> textValues(String output) {
        List<String> values = new ArrayList<>();
        try {
            collectStrings(JSON.readValue(output, Object.class), values);
        } catch (JacksonException ex) {
            values.add(output); // not JSON: the whole text is one value
        }
        return values.stream().map(value -> normalize(value)).toList();
    }

    /* Walks the parsed JSON: maps and lists are opened, strings are kept, numbers and booleans are skipped. */
    private static void collectStrings(Object node, List<String> values) {
        if (node instanceof String value) {
            values.add(value);
        } else if (node instanceof Map<?, ?> map) {
            map.values().forEach(child -> collectStrings(child, values));
        } else if (node instanceof List<?> list) {
            list.forEach(child -> collectStrings(child, values));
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
