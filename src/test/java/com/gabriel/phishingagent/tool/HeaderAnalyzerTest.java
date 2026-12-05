package com.gabriel.phishingagent.tool;

import com.gabriel.phishingagent.risk.Finding;
import com.gabriel.phishingagent.risk.FindingCode;
import com.gabriel.phishingagent.service.EmlParser;
import jakarta.mail.internet.MimeMessage;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class HeaderAnalyzerTest {

    private final HeaderAnalyzer analyzer = new HeaderAnalyzer();

    @Test
    void readsAuthenticationResults() {
        HeaderReport report = analyzer.analyze(message("""
                Authentication-Results: mx.receiver.example; spf=softfail smtp.mailfrom=evil.example; dkim=none; dmarc=fail header.from=paypal.com
                From: service@paypal.com
                Subject: Test

                Body
                """));

        assertThat(report.authenticationResultsPresent()).isTrue();
        assertThat(report.spf()).isEqualTo("softfail");
        assertThat(report.dkim()).isEqualTo("none");
        assertThat(report.dmarc()).isEqualTo("fail");
        assertThat(codes(analyzer.findings(report, 1L)))
                .containsExactlyInAnyOrder(FindingCode.SPF_FAIL, FindingCode.DMARC_FAIL); // dkim=none is not a failure
    }

    @Test
    void missingAuthenticationResultsIsUnknownAndAddsNoPoints() {
        HeaderReport report = analyzer.analyze(message("""
                From: someone@example.com
                Subject: Test

                Body
                """));

        assertThat(report.authenticationResultsPresent()).isFalse();
        assertThat(report.spf()).isEqualTo(HeaderAnalyzer.UNKNOWN);
        assertThat(report.dmarc()).isEqualTo(HeaderAnalyzer.UNKNOWN);
        assertThat(analyzer.findings(report, 1L)).isEmpty();
    }

    @Test
    void replyToFromAnotherOrganizationIsAMismatch() {
        HeaderReport report = analyzer.analyze(message("""
                From: "PayPal Security" <service@paypal.com>
                Reply-To: support@paypa1-secure.example
                Subject: Test

                Body
                """));

        assertThat(report.replyToDomain()).isEqualTo("paypa1-secure.example");
        assertThat(codes(analyzer.findings(report, 1L))).containsExactly(FindingCode.REPLY_TO_MISMATCH);
    }

    @Test
    void subdomainOfTheSameOrganizationIsNotAMismatch() {
        HeaderReport report = analyzer.analyze(message("""
                From: news@example.com
                Reply-To: support@mail.example.com
                Subject: Test

                Body
                """));

        assertThat(analyzer.findings(report, 1L)).isEmpty();
    }

    @Test
    void noReplyToHeaderMeansNoMismatch() {
        HeaderReport report = analyzer.analyze(message("""
                From: news@example.com
                Subject: Test

                Body
                """));

        assertThat(report.replyToAddress()).isNull(); // not the From address, as getReplyTo() would return
        assertThat(analyzer.findings(report, 1L)).isEmpty();
    }

    @Test
    void displayNameShowingAnotherDomainIsSpoofing() {
        HeaderReport report = analyzer.analyze(message("""
                From: "service@paypal.com" <alerts@evil.example>
                Subject: Test

                Body
                """));

        assertThat(report.fromDomain()).isEqualTo("evil.example");
        assertThat(codes(analyzer.findings(report, 1L))).containsExactly(FindingCode.DISPLAY_NAME_SPOOFING);
    }

    @Test
    void keepsOnlyPublicReceivedIps() {
        HeaderReport report = analyzer.analyze(message("""
                Received: from internal.example (internal.example [10.0.0.5])
                    by relay.example; Fri, 27 Nov 2026 10:15:02 -0800
                Received: from mail.sender.example (mail.sender.example [203.0.113.10])
                    by mx.receiver.example; Fri, 27 Nov 2026 10:15:01 -0800
                Received: from localhost ([127.0.0.1]) by mail.sender.example
                From: a@example.com
                Subject: Test

                Body
                """));

        assertThat(report.receivedPublicIps()).containsExactly("203.0.113.10");
    }

    @Test
    void readsTheDeclaredMailClient() {
        HeaderReport report = analyzer.analyze(message("""
                From: a@example.com
                X-Mailer: PHPMailer 6.9.1
                Subject: Test

                Body
                """));

        assertThat(report.mailer()).isEqualTo("PHPMailer 6.9.1");
    }

    @Test
    void readsRawUtf8Headers() {
        HeaderReport report = analyzer.analyze(message("""
                From: "UPS Express Alert" <alert@𝐔𝐏𝐒-client-87515088.𝗻𝗹>
                Reply-To: <no-reply@team-𝐔𝐏𝐒.nl>
                Subject: Test

                Body
                """));

        // Mathematical bold letters have no lowercase form, so they stay as they are
        assertThat(report.fromDomain()).isEqualTo("𝐔𝐏𝐒-client-87515088.𝗻𝗹");
        assertThat(report.fromDisplayName()).isEqualTo("UPS Express Alert");
        assertThat(report.replyToDomain()).isEqualTo("team-𝐔𝐏𝐒.nl");
    }

    private static MimeMessage message(String eml) {
        return new EmlParser().parse("test.eml", eml.getBytes(StandardCharsets.UTF_8)).message();
    }

    private static List<FindingCode> codes(List<Finding> findings) {
        return findings.stream().map(finding -> finding.code()).toList();
    }
}