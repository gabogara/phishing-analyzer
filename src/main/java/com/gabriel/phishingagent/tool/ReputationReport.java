package com.gabriel.phishingagent.tool;

/*
 Result of the reputation check, stored as JSON in tool_call.output.
 host: the host taken from the email.
 source: where the verdict comes from.
 known: false when VirusTotal has never seen this host (a valid answer, not an error).
 malicious: engines that flag it as malicious (the only number that produces a finding).
 suspicious: engines that flag it as suspicious (shown, not scored).
 harmless: engines that consider it harmless.
 undetected: engines with no opinion.
 totalEngines: sum of all engines in the last analysis.
 lastAnalysisDate: when VirusTotal last analyzed it or null.
 communityScore: VirusTotal community votes; negative suggests malicious (shown, not scored).
 */
public record ReputationReport(
        String host,
        String source,
        boolean known,
        int malicious,
        int suspicious,
        int harmless,
        int undetected,
        int totalEngines,
        String lastAnalysisDate,
        Integer communityScore
) {
}