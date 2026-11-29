package com.gabriel.phishingagent.tool;

/*
 One link found in the email. points is the sum of its link signals,
 used to choose the most suspicious link (the one the domain checks investigate).
 */
public record LinkInfo(
        String url,
        String host,
        String displayText,
        boolean fromHtml,
        boolean textMismatch,
        boolean shortener,
        boolean ipHost,
        boolean punycode,
        int points
) {
}