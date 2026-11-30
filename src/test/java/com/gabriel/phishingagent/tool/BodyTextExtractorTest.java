package com.gabriel.phishingagent.tool;

import com.gabriel.phishingagent.service.EmlParser;
import jakarta.mail.internet.MimeMessage;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;

import static org.assertj.core.api.Assertions.assertThat;

class BodyTextExtractorTest {

    private final BodyTextExtractor extractor = new BodyTextExtractor();

    @Test
    void readsPlainTextBody() {
        BodyTextReport report = extractor.analyze(message("""
                From: a@example.com
                Subject: Invoice overdue

                Please pay the attached invoice today.
                """), "Invoice overdue");

        assertThat(report.subject()).isEqualTo("Invoice overdue");
        assertThat(report.text()).isEqualTo("Please pay the attached invoice today.");
        assertThat(report.truncated()).isFalse();
    }

    @Test
    void convertsHtmlToTextWhenThereIsNoPlainVersion() {
        BodyTextReport report = extractor.analyze(message("""
                From: a@example.com
                Subject: Test
                MIME-Version: 1.0
                Content-Type: text/html; charset=UTF-8

                <p>Verify your <b>password</b>   now.</p>
                """), "Test");

        assertThat(report.text()).isEqualTo("Verify your password now.");
    }

    @Test
    void prefersThePlainVersionWhenBothExist() {
        BodyTextReport report = extractor.analyze(message("""
                From: a@example.com
                Subject: Test
                MIME-Version: 1.0
                Content-Type: multipart/alternative; boundary="SEP"

                --SEP
                Content-Type: text/plain; charset=UTF-8

                Plain version
                --SEP
                Content-Type: text/html; charset=UTF-8

                <p>HTML version</p>
                --SEP--
                """), "Test");

        assertThat(report.text()).isEqualTo("Plain version");
    }

    @Test
    void truncatesLongBodies() {
        String longBody = "word ".repeat(1_000); // 5000 characters

        BodyTextReport report = extractor.analyze(message(
                "From: a@example.com\nSubject: Test\n\n" + longBody), "Test");

        assertThat(report.truncated()).isTrue();
        assertThat(report.text()).hasSize(BodyTextExtractor.MAX_TEXT_LENGTH);
        assertThat(report.text()).endsWith(BodyTextExtractor.TRUNCATION_MARKER);
        assertThat(report.originalLength()).isGreaterThan(BodyTextExtractor.MAX_TEXT_LENGTH);
    }

    @Test
    void emptyBodyIsASuccessfulResult() {
        BodyTextReport report = extractor.analyze(message("""
                From: a@example.com
                Subject: Test

                """), "Test");

        assertThat(report.text()).isEmpty();
        assertThat(report.truncated()).isFalse();
    }

    private static MimeMessage message(String eml) {
        return new EmlParser().parse("test.eml", eml.getBytes(StandardCharsets.UTF_8)).message();
    }
}