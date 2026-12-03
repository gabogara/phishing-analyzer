package com.gabriel.phishingagent.ai;

import com.gabriel.phishingagent.entity.InvokedBy;
import com.gabriel.phishingagent.entity.ToolCall;
import com.gabriel.phishingagent.risk.FindingCode;
import com.gabriel.phishingagent.tool.BodyTextReport;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.json.JsonMapper;

import java.util.ArrayList;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class AiFindingValidatorTest {

    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final long HEADER_ID = 908L;
    private static final long BODY_ID = 909L;
    private static final long FAILED_ID = 910L;

    private final AiFindingValidator validator = new AiFindingValidator();

    // The same evidence the payroll email produced in the real run, plus a header with a brand name
    private final List<ToolCall> toolCalls = List.of(
            toolCall(HEADER_ID, "headerAnalysis", true, """
                    {"fromDisplayName":"PayPal Security","fromAddress":"service@paypal.com",
                     "replyToDomain":"paypa1-secure.example"}
                    """),
            toolCall(BODY_ID, "bodyText", true, JSON.writeValueAsString(new BodyTextReport(
                    "Payroll update required",
                    "Hello,\n\nWe are updating our payroll system. Please reply to this email with your\n"
                            + "bank account number and routing number before Friday.",
                    150, false))),
            toolCall(FAILED_ID, "rdapLookup", false, null));

    @Test
    void findingWithRealQuoteIsAccepted() {
        ValidationResult result = validator.validate(List.of(new AiFindingCandidate(
                "PAYMENT_REQUEST", BODY_ID, "reply to this email with your bank account number")), toolCalls);

        assertThat(result.discarded()).isEmpty();
        assertThat(result.accepted()).extracting(finding -> finding.code()).containsExactly(FindingCode.PAYMENT_REQUEST);
        assertThat(result.accepted().getFirst().quote())
                .isEqualTo("reply to this email with your bank account number");
        assertThat(result.accepted().getFirst().detail()).isNull(); // AI free text is never stored as evidence
    }

    @Test
    void quoteToleratesLineBreaksAndCaseButNotOtherWords() {
        // In the email "your" and "bank" are separated by a line break
        AiFindingCandidate sameWords = new AiFindingCandidate(
                "payment_request", BODY_ID, "WITH YOUR BANK ACCOUNT NUMBER");
        AiFindingCandidate otherWords = new AiFindingCandidate(
                "PAYMENT_REQUEST", BODY_ID, "with your credit card number");

        ValidationResult result = validator.validate(List.of(sameWords, otherWords), toolCalls);

        assertThat(result.accepted()).hasSize(1);
        assertThat(result.discarded()).extracting(discarded -> discarded.reason())
                .containsExactly(DiscardReason.QUOTE_NOT_FOUND);
    }

    @Test
    void inventedCodeIsDiscarded() {
        assertReason(new AiFindingCandidate("SUPER_DANGEROUS", BODY_ID, "bank account number"),
                DiscardReason.UNKNOWN_CODE);
    }

    @Test
    void systemCodeCannotBeUsedByTheAi() {
        // A prompt injection could try to force the floor of 70
        assertReason(new AiFindingCandidate("MALICIOUS_REPUTATION", BODY_ID, "bank account number"),
                DiscardReason.NOT_AN_AI_CODE);
    }

    @Test
    void toolCallFromAnotherAnalysisIsDiscarded() {
        assertReason(new AiFindingCandidate("PAYMENT_REQUEST", 12345L, "bank account number"),
                DiscardReason.UNKNOWN_TOOL_CALL);
        assertReason(new AiFindingCandidate("PAYMENT_REQUEST", null, "bank account number"),
                DiscardReason.UNKNOWN_TOOL_CALL);
    }

    @Test
    void failedToolCallIsNotEvidence() {
        assertReason(new AiFindingCandidate("PAYMENT_REQUEST", FAILED_ID, "bank account number"),
                DiscardReason.NO_EVIDENCE);
    }

    @Test
    void trivialQuoteIsDiscarded() {
        assertReason(new AiFindingCandidate("PAYMENT_REQUEST", BODY_ID, "your"),
                DiscardReason.QUOTE_TOO_SHORT);
        assertReason(new AiFindingCandidate("PAYMENT_REQUEST", BODY_ID, null),
                DiscardReason.QUOTE_TOO_SHORT);
    }

    @Test
    void jsonFieldNamesAreNotEvidence() {
        // "routing number" is in the text, but "originalLength" is only a JSON key
        assertReason(new AiFindingCandidate("PAYMENT_REQUEST", BODY_ID, "originalLength"),
                DiscardReason.QUOTE_NOT_FOUND);
    }

    @Test
    void quoteCannotJoinTwoDifferentFields() {
        // The subject ends with "required" and the body starts with "Hello": that phrase exists nowhere
        assertReason(new AiFindingCandidate("PAYMENT_REQUEST", BODY_ID, "payroll update required hello"),
                DiscardReason.QUOTE_NOT_FOUND);
    }

    @Test
    void paymentRequestMustCiteTheBody() {
        // A real quote, but from the headers: requests are something the text says
        assertReason(new AiFindingCandidate("PAYMENT_REQUEST", HEADER_ID, "PayPal Security"),
                DiscardReason.WRONG_EVIDENCE_SOURCE);
    }

    @Test
    void brandImpersonationMayCiteTheHeaders() {
        ValidationResult result = validator.validate(List.of(
                new AiFindingCandidate("BRAND_IMPERSONATION", HEADER_ID, "PayPal Security")), toolCalls);

        assertThat(result.discarded()).isEmpty();
        assertThat(result.accepted()).extracting(finding -> finding.code())
                .containsExactly(FindingCode.BRAND_IMPERSONATION);
    }

    @Test
    void onlyTheFirstTenCandidatesAreConsidered() {
        List<AiFindingCandidate> flood = new ArrayList<>();
        for (int i = 0; i < 12; i++) {
            flood.add(new AiFindingCandidate("PAYMENT_REQUEST", BODY_ID, "bank account number"));
        }

        ValidationResult result = validator.validate(flood, toolCalls);

        assertThat(result.accepted()).hasSize(AiFindingValidator.MAX_CANDIDATES);
        assertThat(result.discarded()).hasSize(2)
                .allMatch(discarded -> discarded.reason() == DiscardReason.TOO_MANY_FINDINGS);
    }

    @Test
    void missingOrNullCandidatesAreHandled() {
        assertThat(validator.validate(null, toolCalls).accepted()).isEmpty();

        List<AiFindingCandidate> withNull = new ArrayList<>();
        withNull.add(null);
        assertThat(validator.validate(withNull, toolCalls).discarded()).isEmpty();
    }

    private void assertReason(AiFindingCandidate candidate, DiscardReason expected) {
        ValidationResult result = validator.validate(List.of(candidate), toolCalls);
        assertThat(result.accepted()).isEmpty();
        assertThat(result.discarded()).extracting(discarded -> discarded.reason()).containsExactly(expected);
    }

    private static ToolCall toolCall(long id, String name, boolean success, String output) {
        ToolCall call = new ToolCall();
        call.setId(id);
        call.setAnalysisId(1L);
        call.setToolName(name);
        call.setInvokedBy(InvokedBy.SYSTEM);
        call.setSuccess(success);
        call.setOutput(output);
        call.setError(success ? null : "failed");
        return call;
    }
}