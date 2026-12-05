package com.gabriel.phishingagent.service;

import com.gabriel.phishingagent.exception.InvalidEmailFileException;
import jakarta.mail.MessagingException;
import jakarta.mail.Session;
import jakarta.mail.internet.MimeMessage;
import org.springframework.stereotype.Component;

import java.io.ByteArrayInputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Properties;

/*
 Validates and parses an uploaded .eml file in memory with Jakarta Mail.
    Nothing is sent over the network and attachments are never opened.
 */
@Component
public class EmlParser {

    public static final long MAX_SIZE_BYTES = 5L * 1024 * 1024;
    static final int MAX_SUBJECT_LENGTH = 998;

    /* A real email has at least one of these headers; a random text file has none. */
    private static final List<String> IDENTIFYING_HEADERS = List.of("From", "Date", "Subject", "Message-ID");

    public ParsedEmail parse(String filename, byte[] content) {
        if (content == null || content.length == 0) {
            throw new InvalidEmailFileException("The file is empty");
        }
        if (content.length > MAX_SIZE_BYTES) {
            throw new InvalidEmailFileException("The file is larger than 5 MB");
        }
        if (filename == null || !filename.toLowerCase(Locale.ROOT).endsWith(".eml")) {
            throw new InvalidEmailFileException("Only .eml files are accepted");
        }

        MimeMessage message = readMessage(content);
        return new ParsedEmail(message, sha256(content), subjectOf(message));
    }

    private static MimeMessage readMessage(byte[] content) {
        try {
            // A Session without server settings: Jakarta Mail only parses, it never connects anywhere
            Properties props = new Properties();
            props.setProperty("mail.mime.allowutf8", "true"); // RFC 6532: headers may be raw UTF-8
            MimeMessage message = new MimeMessage(Session.getInstance(props), new ByteArrayInputStream(content));

            for (String header : IDENTIFYING_HEADERS) {
                if (message.getHeader(header) != null) {
                    return message;
                }
            }
            throw new InvalidEmailFileException("The file does not look like an email (no email headers found)");
        } catch (MessagingException ex) {
            throw new InvalidEmailFileException("The file is not a readable email");
        }
    }

    private static String subjectOf(MimeMessage message) {
        try {
            String subject = message.getSubject(); // already decoded (=?UTF-8?B?...?= becomes plain text)
            if (subject == null || subject.isBlank()) {
                return null;
            }
            String clean = subject.strip();
            return clean.length() <= MAX_SUBJECT_LENGTH ? clean : clean.substring(0, MAX_SUBJECT_LENGTH);
        } catch (MessagingException ex) {
            return null; // a broken subject must not stop the analysis
        }
    }

    static String sha256(byte[] content) {
        try {
            byte[] hash = MessageDigest.getInstance("SHA-256").digest(content);
            return HexFormat.of().formatHex(hash); // lowercase hex, as the database CHECK expects
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 is not available", ex);
        }
    }
}