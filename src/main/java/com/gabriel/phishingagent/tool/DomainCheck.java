package com.gabriel.phishingagent.tool;

import com.gabriel.phishingagent.risk.Finding;
import com.gabriel.phishingagent.risk.RequiredCheck;

import java.util.List;

/*
 A check that investigates one domain or IP taken from the email: rdapLookup, ipInfo, reputation.
 The analysis service runs all of them in order; the AI agent's tool will reuse them.
 T: the report this check produces, stored as JSON in tool_call.output.
 */
public interface DomainCheck<T> {

    /* Which required check this is: gives the tool name and how its status is tracked. */
    RequiredCheck requiredCheck();

    /* False means NOT_APPLICABLE: there is nothing this check can ask about this host. */
    boolean appliesTo(String host);

    /* Runs the check. Any exception makes it FAILED. */
    T lookup(String host);

    /* Findings from the report. Default: none (ipInfo is context only). */
    default List<Finding> findings(T report, Long toolCallId) {
        return List.of();
    }
}
