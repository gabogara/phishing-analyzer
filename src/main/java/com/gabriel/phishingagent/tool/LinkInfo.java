package com.gabriel.phishingagent.tool;

/*
 One link found in the email. points is the sum of its link signals,
 used to choose the most suspicious link (the one the domain checks investigate).
 url is the real destination; wrappedBy names the service that wrapped it (null when it was not wrapped).
 */
public record LinkInfo(
        String url,
        String host,
        String wrappedBy,
        String displayText,
        boolean fromHtml,
        boolean textMismatch,
        boolean shortener,
        boolean ipHost,
        boolean punycode,
        int points
) {
}