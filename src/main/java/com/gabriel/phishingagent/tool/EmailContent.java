package com.gabriel.phishingagent.tool;

import jakarta.mail.MessagingException;
import jakarta.mail.Multipart;
import jakarta.mail.Part;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

/*
 The readable text of an email: its text/plain and text/html parts, already decoded.
 Attachments and nested emails are skipped:
 they are out of the MVP scope and never opened.
 */
public record EmailContent(List<String> plainParts, List<String> htmlParts) {

    private static final int MAX_DEPTH = 10;

    public static EmailContent read(Part message) throws MessagingException, IOException {
        List<String> plain = new ArrayList<>();
        List<String> html = new ArrayList<>();
        collect(message, plain, html, 0);
        return new EmailContent(List.copyOf(plain), List.copyOf(html));
    }

    private static void collect(Part part, List<String> plain, List<String> html, int depth)
            throws MessagingException, IOException {
        if (depth > MAX_DEPTH || isAttachment(part)) {
            return;
        }
        if (part.isMimeType("text/plain")) {
            if (part.getContent() instanceof String text) {
                plain.add(text);
            }
        } else if (part.isMimeType("text/html")) {
            if (part.getContent() instanceof String text) {
                html.add(text);
            }
        } else if (part.isMimeType("multipart/*")) {
            Multipart multipart = (Multipart) part.getContent();
            for (int i = 0; i < multipart.getCount(); i++) {
                collect(multipart.getBodyPart(i), plain, html, depth + 1);
            }
        }
        // (forwarded emails), images and other types are ignored in the MVP
    }

    private static boolean isAttachment(Part part) throws MessagingException {
        return Part.ATTACHMENT.equalsIgnoreCase(part.getDisposition()) || part.getFileName() != null;
    }
}