package com.gabriel.phishingagent.ai;

import com.gabriel.phishingagent.entity.Coverage;
import com.gabriel.phishingagent.entity.RiskLevel;
import com.gabriel.phishingagent.risk.RiskAssessment;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class AiAnalystTest {

    private final ClaudeClient claude = mock(ClaudeClient.class);
    private final AiAnalyst analyst = new AiAnalyst(claude);
    private final RiskAssessment base = new RiskAssessment(10, RiskLevel.LOW, Coverage.FULL,
            10, 0, false, null, List.of(), List.of());

    @Test
    void readsFindingsAndExplanation() {
        when(claude.modelName()).thenReturn("claude-test");
        when(claude.complete(anyString(), anyString())).thenReturn("""
                {"findings":[{"code":"PAYMENT_REQUEST","toolCallId":909,"quote":"bank account number"}],
                 "explanation":"The email asks for   bank details."}
                """);

        AiReview review = analyst.review(base, List.of(), List.of());

        assertThat(review.findings()).containsExactly(
                new AiFindingCandidate("PAYMENT_REQUEST", 909L, "bank account number"));
        assertThat(review.explanation()).isEqualTo("The email asks for bank details.");
        assertThat(review.model()).isEqualTo("claude-test");
        verify(claude).complete(eq(AiPrompt.SYSTEM), anyString()); // rules always go as the system message
    }

    @Test
    void acceptsJsonWrappedInMarkdownAndExtraFields() {
        when(claude.complete(anyString(), anyString())).thenReturn("""
                Here is my analysis:
                ```json
                {"findings":[{"code":"CREDENTIAL_REQUEST","toolCallId":1,"quote":"verify your password","detail":"x"}],
                 "explanation":"Asks for a password.","confidence":0.9}
                ```
                """);

        AiReview review = analyst.review(base, List.of(), List.of());

        assertThat(review.findings()).hasSize(1);
        assertThat(review.findings().getFirst().code()).isEqualTo("CREDENTIAL_REQUEST");
    }

    @Test
    void missingFindingsMeanNone() {
        when(claude.complete(anyString(), anyString())).thenReturn("{\"explanation\":\"Nothing to add.\"}");

        assertThat(analyst.review(base, List.of(), List.of()).findings()).isEmpty();
    }

    @Test
    void emptyOrNonJsonAnswersAreErrors() {
        when(claude.complete(anyString(), anyString())).thenReturn("   ");
        assertThatThrownBy(() -> analyst.review(base, List.of(), List.of())).hasMessageContaining("empty answer");

        when(claude.complete(anyString(), anyString())).thenReturn("I cannot help with that.");
        assertThatThrownBy(() -> analyst.review(base, List.of(), List.of())).hasMessageContaining("not a JSON object");
    }

    @Test
    void longExplanationIsShortened() {
        String longText = "word ".repeat(400);
        when(claude.complete(anyString(), anyString()))
                .thenReturn("{\"findings\":[],\"explanation\":\"" + longText + "\"}");

        String explanation = analyst.review(base, List.of(), List.of()).explanation();

        assertThat(explanation).hasSizeLessThanOrEqualTo(AiAnalyst.MAX_EXPLANATION_LENGTH + 6).endsWith(" [...]");
    }
}