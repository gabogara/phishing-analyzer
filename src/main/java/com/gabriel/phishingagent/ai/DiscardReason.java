package com.gabriel.phishingagent.ai;

/* Why an AI finding was rejected. Shown to the reader, so the rules are visible. */
public enum DiscardReason {
    TOO_MANY_FINDINGS,
    UNKNOWN_CODE,
    NOT_AN_AI_CODE,
    UNKNOWN_TOOL_CALL,
    NO_EVIDENCE,
    WRONG_EVIDENCE_SOURCE,
    QUOTE_TOO_SHORT,
    QUOTE_NOT_FOUND
}