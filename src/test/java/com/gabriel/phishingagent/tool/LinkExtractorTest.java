package com.gabriel.phishingagent.tool;

import com.gabriel.phishingagent.risk.Finding;
import com.gabriel.phishingagent.risk.FindingCode;
import com.gabriel.phishingagent.service.EmlParser;
import jakarta.mail.internet.MimeMessage;
import org.junit.jupiter.api.Test;
import org.springframework.core.io.ClassPathResource;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class LinkExtractorTest {

    private final LinkExtractor extractor = new LinkExtractor();

    @Test
    void findsLinksInPlainTextWithoutSignals() {
        LinkReport report = extractor.analyze(message("""
                From: a@example.com
                Subject: Test

                Visit https://paypa1-secure.example/login.
                """));

        assertThat(report.totalLinks()).isEqualTo(1);
        assertThat(report.links().get(0).url()).isEqualTo("https://paypa1-secure.example/login"); // final "." removed
        assertThat(report.mostSuspiciousHost()).isEqualTo("paypa1-secure.example");
        assertThat(extractor.findings(report, 1L)).isEmpty();
    }

    @Test
    void htmlLinkShowingAnotherDomainIsAMismatch() throws IOException {
        LinkReport report = extractor.analyze(sample("emails/html-phishing.eml"));

        assertThat(report.totalLinks()).isEqualTo(2); // same links in both parts count once
        assertThat(report.trackingPixels()).isEqualTo(1);
        assertThat(codes(extractor.findings(report, 1L)))
                .containsExactlyInAnyOrder(FindingCode.LINK_TEXT_MISMATCH, FindingCode.URL_SHORTENER);
        // The mismatch (20 points) beats the shortener (10 points)
        assertThat(report.mostSuspiciousHost()).isEqualTo("paypa1-secure.example");
    }

    @Test
    void textShowingTheSameOrganizationIsNotAMismatch() {
        LinkReport report = extractor.analyze(htmlMessage(
                "<a href=\"https://paypal.com/signin\">www.paypal.com</a>"));

        assertThat(extractor.findings(report, 1L)).isEmpty();
    }

    @Test
    void detectsIpHostAndUnicodeLookAlike() {
        LinkReport report = extractor.analyze(htmlMessage("""
                <a href="http://203.0.113.7/login">Log in</a>
                <a href="https://p\u0430ypal.com/login">Log in</a>
                """));

        assertThat(report.links()).extracting(link -> link.host())
                .containsExactly("203.0.113.7", "xn--pypal-4ve.com");
        assertThat(codes(extractor.findings(report, 1L)))
                .containsExactlyInAnyOrder(FindingCode.IP_AS_HOST, FindingCode.PUNYCODE_DOMAIN);
    }

    @Test
    void userInfoTrickResolvesToTheRealHost() {
        assertThat(LinkExtractor.hostOf("https://paypal.com@evil.example/login")).isEqualTo("evil.example");
    }

    @Test
    void emailWithoutLinksIsASuccessfulResult() {
        LinkReport report = extractor.analyze(message("""
                From: a@example.com
                Subject: Test

                Please reply with your bank details.
                """));

        assertThat(report.totalLinks()).isZero();
        assertThat(report.mostSuspiciousHost()).isNull();
        assertThat(extractor.findings(report, 1L)).isEmpty();
    }

    @Test
    void skipsNonWebLinksAndAttachments() {
        LinkReport report = extractor.analyze(message("""
                From: a@example.com
                Subject: Test
                MIME-Version: 1.0
                Content-Type: multipart/mixed; boundary="SEP"

                --SEP
                Content-Type: text/html; charset=UTF-8

                <a href="mailto:help@example.com">Write to us</a>
                <a href="https://example.com/help">Help</a>
                --SEP
                Content-Type: text/plain; name="notes.txt"
                Content-Disposition: attachment; filename="notes.txt"

                https://inside-attachment.example/never-read
                --SEP--
                """));

        assertThat(report.links()).extracting(link -> link.host()).containsExactly("example.com");
    }

    @Test
    void safeLinksIsUnwrappedToTheRealDestination() {
        LinkReport report = extractor.analyze(message("""
                From: a@example.com
                Subject: Test

                Open https://na01.safelinks.protection.outlook.com/?url=http%3A%2F%2Femailservicesnetau.com%2F4cQUXF&data=05%7C02%7C%7C8f48
                """));

        LinkInfo link = report.links().get(0);
        assertThat(link.url()).isEqualTo("http://emailservicesnetau.com/4cQUXF");
        assertThat(link.host()).isEqualTo("emailservicesnetau.com");
        assertThat(link.wrappedBy()).isEqualTo(LinkExtractor.OUTLOOK_SAFELINKS);
        assertThat(report.mostSuspiciousHost()).isEqualTo("emailservicesnetau.com");
    }

    @Test
    void safeLinksShowingItsRealDestinationIsNotAMismatch() {
        LinkReport report = extractor.analyze(htmlMessage("""
                <a href="https://na01.safelinks.protection.outlook.com/?url=https%3A%2F%2Fwww.direct-deals.nl%2Foffer&amp;data=05%7C02">www.direct-deals.nl</a>
                """));

        assertThat(report.links().get(0).host()).isEqualTo("www.direct-deals.nl");
        assertThat(extractor.findings(report, 1L)).isEmpty();
    }

    @Test
    void safeLinksWithoutAValidUrlParameterIsKeptAsItIs() {
        String noParameter = "https://na01.safelinks.protection.outlook.com/?data=05%7C02";
        String invalidParameter = "https://na01.safelinks.protection.outlook.com/?url=not%20a%20link&data=05";
        LinkReport report = extractor.analyze(htmlMessage(
                "<a href=\"" + noParameter + "\">Open</a> <a href=\"" + invalidParameter + "\">Open</a>"));

        assertThat(report.links()).extracting(link -> link.url()).containsExactly(noParameter, invalidParameter);
        assertThat(report.links()).extracting(link -> link.host())
                .containsOnly("na01.safelinks.protection.outlook.com");
        assertThat(report.links()).extracting(link -> link.wrappedBy()).containsOnlyNulls();
    }

    @Test
    void repeatedUrlKeepsTheMostSuspiciousLink() {
        LinkReport report = extractor.analyze(htmlMessage("""
                <a href="https://na01.safelinks.protection.outlook.com/?url=http%3A%2F%2Fhomtail.online%2Foffer&amp;data=05%7C01">Klik hier</a>
                <a href="https://na01.safelinks.protection.outlook.com/?url=http%3A%2F%2Fhomtail.online%2Foffer&amp;data=05%7C02">www.direct-deals.nl</a>
                """));

        assertThat(report.links()).extracting(link -> link.url()).containsExactly("http://homtail.online/offer");
        assertThat(codes(extractor.findings(report, 1L))).containsExactly(FindingCode.LINK_TEXT_MISMATCH);
    }

    @Test
    void normalLinkIsNotUnwrapped() {
        LinkReport report = extractor.analyze(htmlMessage(
                "<a href=\"https://example.com/help?url=https%3A%2F%2Fother.example\">Help</a>"));

        LinkInfo link = report.links().get(0);
        assertThat(link.url()).isEqualTo("https://example.com/help?url=https%3A%2F%2Fother.example");
        assertThat(link.host()).isEqualTo("example.com");
        assertThat(link.wrappedBy()).isNull();
    }

    private static MimeMessage message(String eml) {
        return new EmlParser().parse("test.eml", eml.getBytes(StandardCharsets.UTF_8)).message();
    }

    private static MimeMessage htmlMessage(String body) {
        return message("""
                From: a@example.com
                Subject: Test
                MIME-Version: 1.0
                Content-Type: text/html; charset=UTF-8

                """ + body);
    }

    private static MimeMessage sample(String path) throws IOException {
        byte[] content = new ClassPathResource(path).getContentAsByteArray();
        return new EmlParser().parse("sample.eml", content).message();
    }

    private static List<FindingCode> codes(List<Finding> findings) {
        return findings.stream().map(finding -> finding.code()).toList();
    }
}