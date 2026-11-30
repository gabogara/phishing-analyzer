package com.gabriel.phishingagent.tool;

/*
 The subject and body of the email as plain text, exactly as the AI will read them.
 Stored as JSON in tool_call.output, so AI quotes can be checked against the same text.
 Untrusted content: it was written by the sender.
 */
public record BodyTextReport(
        String subject,
        String text,
        int originalLength,
        boolean truncated
) {
}