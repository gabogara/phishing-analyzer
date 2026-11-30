package com.gabriel.phishingagent.tool;

import jakarta.mail.MessagingException;
import jakarta.mail.internet.MimeMessage;
import org.jsoup.Jsoup;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.util.List;

/*
 Required check bodyText: turns the email body into clean plain text for the AI.
 It produces no findings by itself: the AI interprets this text, and Java validates what the AI says.
 */
@Component
public class BodyTextExtractor {

    static final int MAX_TEXT_LENGTH = 2_000;
    static final String TRUNCATION_MARKER = " [...]";

    public BodyTextReport analyze(MimeMessage message, String subject) {
        EmailContent content;
        try {
            content = EmailContent.read(message);
        } catch (MessagingException | IOException ex) {
            throw new IllegalStateException("Could not read the email body", ex);
        }

        // Prefer the plain-text version; if there is none, convert the HTML to text
        List<String> parts = content.plainParts().isEmpty()
                ? content.htmlParts().stream().map(html -> Jsoup.parse(html).text()).toList()
                : content.plainParts();

        String fullText = normalize(String.join("\n\n", parts));
        boolean truncated = fullText.length() > MAX_TEXT_LENGTH;
        String text = truncated
                ? fullText.substring(0, MAX_TEXT_LENGTH - TRUNCATION_MARKER.length()) + TRUNCATION_MARKER
                : fullText;

        return new BodyTextReport(subject, text, fullText.length(), truncated);
    }

    /* Collapses runs of spaces and blank lines, so the AI reads text and not layout. */
    static String normalize(String text) {
        return text
                .replace("\r\n", "\n")
                .replaceAll("[ \\t\\x0B\\f]+", " ")
                .replaceAll("\\n\\s*\\n+", "\n\n")
                .strip();
    }
}