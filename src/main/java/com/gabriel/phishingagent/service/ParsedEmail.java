package com.gabriel.phishingagent.service;

import jakarta.mail.internet.MimeMessage;

/* An .eml parsed once in memory. The raw file is never stored. */
public record ParsedEmail(
        MimeMessage message,
        String sha256,
        String subject
) {
}