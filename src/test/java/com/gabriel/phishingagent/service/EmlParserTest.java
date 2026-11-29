package com.gabriel.phishingagent.service;

import com.gabriel.phishingagent.exception.InvalidEmailFileException;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class EmlParserTest {

    private final EmlParser parser = new EmlParser();

    @Test
    void parsesSubjectAndComputesHash() {
        ParsedEmail email = parser.parse("mail.eml", bytes("""
                From: sender@example.com
                Subject: Invoice overdue

                Body text
                """));

        assertThat(email.subject()).isEqualTo("Invoice overdue");
        assertThat(email.sha256()).matches("[0-9a-f]{64}");
        assertThat(email.message()).isNotNull();
    }

    @Test
    void decodesEncodedSubject() {
        ParsedEmail email = parser.parse("mail.eml", bytes("""
                From: sender@example.com
                Subject: =?UTF-8?B?VHUgY3VlbnRhIGhhIHNpZG8gc3VzcGVuZGlkYQ==?=

                Body
                """));

        assertThat(email.subject()).isEqualTo("Tu cuenta ha sido suspendida");
    }

    @Test
    void blankSubjectIsStoredAsNull() {
        ParsedEmail email = parser.parse("mail.eml", bytes("""
                From: sender@example.com
                Subject:   \s

                Body
                """));

        assertThat(email.subject()).isNull();
    }

    @Test
    void sameFileAlwaysGivesSameHash() {
        byte[] content = bytes("From: sender@example.com\n\nBody\n");

        assertThat(parser.parse("a.eml", content).sha256())
                .isEqualTo(parser.parse("b.eml", content).sha256());
    }

    @Test
    void rejectsEmptyFileAndWrongExtension() {
        assertThatThrownBy(() -> parser.parse("mail.eml", new byte[0]))
                .isInstanceOf(InvalidEmailFileException.class)
                .hasMessage("The file is empty");
        assertThatThrownBy(() -> parser.parse("mail.txt", bytes("From: a@example.com\n\nBody")))
                .isInstanceOf(InvalidEmailFileException.class)
                .hasMessage("Only .eml files are accepted");
    }

    @Test
    void rejectsFileWithoutEmailHeaders() {
        assertThatThrownBy(() -> parser.parse("notes.eml", bytes("just some random text\nwith two lines\n")))
                .isInstanceOf(InvalidEmailFileException.class)
                .hasMessageContaining("does not look like an email");
    }

    private static byte[] bytes(String text) {
        return text.getBytes(StandardCharsets.UTF_8);
    }
}