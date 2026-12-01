package com.gabriel.phishingagent.service;

import java.util.Optional;

/*
 The domain the analysis investigates, and where it was taken from.
 Stored as JSON in tool_call.input, so the reader sees why this domain was chosen.
 */
public record DomainTarget(String host, Source chosenFrom) {

    public enum Source {
        /* The most suspicious link: where the attacker wants the victim to go. */
        LINK,
        /* Where replies would go: the attacker's domain in emails without links. */
        REPLY_TO,
        /* The sender's domain: often the real brand when spoofed, so it is the last option. */
        FROM
    }

    /* Picks the first value that exists, in order of suspicion: link, Reply-To, From. */
    public static Optional<DomainTarget> choose(String linkHost, String replyToDomain, String fromDomain) {
        if (exists(linkHost)) {
            return Optional.of(new DomainTarget(linkHost, Source.LINK));
        }
        if (exists(replyToDomain)) {
            return Optional.of(new DomainTarget(replyToDomain, Source.REPLY_TO));
        }
        if (exists(fromDomain)) {
            return Optional.of(new DomainTarget(fromDomain, Source.FROM));
        }
        return Optional.empty();
    }

    // HeaderAnalyzer uses "unknown" when a header is missing or cannot be read
    private static boolean exists(String value) {
        return value != null && !value.isBlank() && !"unknown".equalsIgnoreCase(value);
    }
}