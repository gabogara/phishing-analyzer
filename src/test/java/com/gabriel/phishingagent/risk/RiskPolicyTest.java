package com.gabriel.phishingagent.risk;

import com.gabriel.phishingagent.entity.Coverage;
import com.gabriel.phishingagent.entity.RiskLevel;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class RiskPolicyTest {

    private final RiskPolicy riskPolicy = new RiskPolicy();

    // ---------- Score ----------

    @Test
    void cleanEmailWithAllChecksIsLowAndFull() {
        RiskAssessment result = riskPolicy.assess(List.of(), allSucceeded());

        assertThat(result.riskScore()).isZero();
        assertThat(result.riskLevel()).isEqualTo(RiskLevel.LOW);
        assertThat(result.coverage()).isEqualTo(Coverage.FULL);
        assertThat(result.failedChecks()).isEmpty();
    }

    @Test
    void paypalWithoutAiIsHighThanksToTheFloor() {
        RiskAssessment result = riskPolicy.assess(paypalSystemFindings(), allSucceeded());

        assertThat(result.systemPoints()).isEqualTo(65);
        assertThat(result.aiPoints()).isZero();
        assertThat(result.riskScore()).isEqualTo(70);
        assertThat(result.riskLevel()).isEqualTo(RiskLevel.HIGH);
        assertThat(result.floorApplied()).isTrue(); // 65 was raised to the 70 floor
        assertThat(result.floorReason()).isEqualTo("malicious reputation");
    }

    @Test
    void paypalWithAiSignalIs75() {
        List<Finding> findings = new ArrayList<>(paypalSystemFindings());
        findings.add(Finding.ai(FindingCode.CREDENTIAL_REQUEST, 103L, "Verify your password within 24 hours"));

        RiskAssessment result = riskPolicy.assess(findings, allSucceeded());

        assertThat(result.systemPoints()).isEqualTo(65);
        assertThat(result.aiPoints()).isEqualTo(10);
        assertThat(result.riskScore()).isEqualTo(75);
        assertThat(result.riskLevel()).isEqualTo(RiskLevel.HIGH);
        assertThat(result.floorApplied()).isFalse(); // 75 is already above the floor
        assertThat(result.floorReason()).isNull();
    }

    @Test
    void maliciousReputationAloneSetsTheFloor() {
        RiskAssessment result = riskPolicy.assess(
                List.of(Finding.system(FindingCode.MALICIOUS_REPUTATION, 1L, "Flagged")), allSucceeded());

        assertThat(result.riskScore()).isEqualTo(70);
        assertThat(result.riskLevel()).isEqualTo(RiskLevel.HIGH);
        assertThat(result.floorApplied()).isTrue();
    }

    @Test
    void aiContributionIsCappedAndCannotReachMediumAlone() {
        List<Finding> findings = List.of(
                Finding.ai(FindingCode.BRAND_IMPERSONATION, 1L, "PayPal Security Team"),
                Finding.ai(FindingCode.CREDENTIAL_REQUEST, 1L, "enter your password"),
                Finding.ai(FindingCode.PAYMENT_REQUEST, 1L, "pay the fee"));

        RiskAssessment result = riskPolicy.assess(findings, allSucceeded());

        assertThat(result.aiPoints()).isEqualTo(RiskPolicy.AI_POINTS_CAP);
        assertThat(result.riskScore()).isEqualTo(15);
        assertThat(result.riskLevel()).isEqualTo(RiskLevel.LOW);
    }

    @Test
    void repeatedCodeCountsOnce() {
        List<Finding> findings = List.of(
                Finding.system(FindingCode.LINK_TEXT_MISMATCH, 1L, "Link 1"),
                Finding.system(FindingCode.LINK_TEXT_MISMATCH, 1L, "Link 2"),
                Finding.system(FindingCode.LINK_TEXT_MISMATCH, 1L, "Link 3"));

        RiskAssessment result = riskPolicy.assess(findings, allSucceeded());

        assertThat(result.riskScore()).isEqualTo(20);
    }

    @Test
    void scoreIsCappedAt100() {
        List<Finding> findings = new ArrayList<>();
        for (FindingCode code : FindingCode.values()) {
            findings.add(code.source() == FindingSource.SYSTEM
                    ? Finding.system(code, 1L, "detail")
                    : Finding.ai(code, 1L, "quote"));
        }

        RiskAssessment result = riskPolicy.assess(findings, allSucceeded());

        assertThat(result.riskScore()).isEqualTo(RiskPolicy.MAX_SCORE);
        assertThat(result.riskLevel()).isEqualTo(RiskLevel.HIGH);
    }

    @Test
    void levelThresholds() {
        // Real findings are multiples of 5, so 39 and 69 can only be tested directly
        assertThat(RiskPolicy.levelFor(0)).isEqualTo(RiskLevel.LOW);
        assertThat(RiskPolicy.levelFor(39)).isEqualTo(RiskLevel.LOW);
        assertThat(RiskPolicy.levelFor(40)).isEqualTo(RiskLevel.MEDIUM);
        assertThat(RiskPolicy.levelFor(69)).isEqualTo(RiskLevel.MEDIUM);
        assertThat(RiskPolicy.levelFor(70)).isEqualTo(RiskLevel.HIGH);
        assertThat(RiskPolicy.levelFor(100)).isEqualTo(RiskLevel.HIGH);
    }

    // ---------- Critical checks ----------

    @Test
    void criticalFailureWithLowIsInconclusive() {
        RiskAssessment result = riskPolicy.assess(List.of(), with(RequiredCheck.REPUTATION, CheckStatus.FAILED));

        assertThat(result.riskLevel()).isEqualTo(RiskLevel.INCONCLUSIVE);
        assertThat(result.riskScore()).isNull();
        assertThat(result.coverage()).isEqualTo(Coverage.PARTIAL);
        assertThat(result.failedChecks()).containsExactly("reputation");
    }

    @Test
    void criticalFailureWithMediumKeepsMedium() {
        List<Finding> findings = List.of(
                Finding.system(FindingCode.LINK_TEXT_MISMATCH, 1L, "Mismatch"),
                Finding.system(FindingCode.YOUNG_DOMAIN, 2L, "3 days old"),
                Finding.system(FindingCode.IP_AS_HOST, 1L, "http://203.0.113.7/login"));

        RiskAssessment result = riskPolicy.assess(findings, with(RequiredCheck.REPUTATION, CheckStatus.FAILED));

        assertThat(result.riskScore()).isEqualTo(55);
        assertThat(result.riskLevel()).isEqualTo(RiskLevel.MEDIUM);
        assertThat(result.coverage()).isEqualTo(Coverage.PARTIAL);
    }

    @Test
    void criticalFailureWithHighKeepsHigh() {
        List<Finding> findings = List.of(
                Finding.system(FindingCode.DMARC_FAIL, 1L, "DMARC fail"),
                Finding.system(FindingCode.DISPLAY_NAME_SPOOFING, 1L, "PayPal name, other address"),
                Finding.system(FindingCode.REPLY_TO_MISMATCH, 1L, "Reply-To differs"),
                Finding.system(FindingCode.YOUNG_DOMAIN, 2L, "2 days old"),
                Finding.system(FindingCode.PUNYCODE_DOMAIN, 3L, "xn--pypal-4ve.example"));

        RiskAssessment result = riskPolicy.assess(findings, with(RequiredCheck.REPUTATION, CheckStatus.FAILED));

        assertThat(result.riskScore()).isEqualTo(75);
        assertThat(result.riskLevel()).isEqualTo(RiskLevel.HIGH);
        assertThat(result.coverage()).isEqualTo(Coverage.PARTIAL);
    }

    @Test
    void extractLinksIsCritical() {
        RiskAssessment result = riskPolicy.assess(List.of(), with(RequiredCheck.EXTRACT_LINKS, CheckStatus.FAILED));

        assertThat(result.riskLevel()).isEqualTo(RiskLevel.INCONCLUSIVE);
        assertThat(result.failedChecks()).containsExactly("extractLinks");
    }

    @Test
    void nonCriticalFailureGivesPartialAndKeepsTheLevel() {
        RiskAssessment result = riskPolicy.assess(List.of(), with(RequiredCheck.RDAP_LOOKUP, CheckStatus.FAILED));

        assertThat(result.riskScore()).isZero();
        assertThat(result.riskLevel()).isEqualTo(RiskLevel.LOW);
        assertThat(result.coverage()).isEqualTo(Coverage.PARTIAL);
        assertThat(result.failedChecks()).containsExactly("rdapLookup");
    }

    // ---------- Missing and not applicable checks ----------

    @Test
    void requiredCheckThatNeverRanCountsAsFailed() {
        Map<RequiredCheck, CheckStatus> statuses = allSucceeded();
        statuses.remove(RequiredCheck.REPUTATION); // the caller forgot it, or it never ran

        RiskAssessment result = riskPolicy.assess(List.of(), statuses);

        assertThat(result.coverage()).isEqualTo(Coverage.PARTIAL);
        assertThat(result.failedChecks()).containsExactly("reputation");
        assertThat(result.riskLevel()).isEqualTo(RiskLevel.INCONCLUSIVE); // reputation is critical
    }

    @Test
    void notApplicableIsNotAFailure() {
        // The most suspicious link points to an IP address: there is no domain for RDAP
        Map<RequiredCheck, CheckStatus> statuses = with(RequiredCheck.RDAP_LOOKUP, CheckStatus.NOT_APPLICABLE);
        List<Finding> findings = List.of(
                Finding.system(FindingCode.IP_AS_HOST, 1L, "http://203.0.113.7/login"));

        RiskAssessment result = riskPolicy.assess(findings, statuses);

        assertThat(result.coverage()).isEqualTo(Coverage.FULL);
        assertThat(result.failedChecks()).isEmpty();
        assertThat(result.notApplicableChecks()).containsExactly("rdapLookup");
        assertThat(result.riskScore()).isEqualTo(15);
        assertThat(result.riskLevel()).isEqualTo(RiskLevel.LOW);
    }

    // ---------- Findings ----------

    @Test
    void findingsCannotUseTheOtherSourceCodes() {
        assertThatThrownBy(() -> Finding.system(FindingCode.CREDENTIAL_REQUEST, 1L, "detail"))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> Finding.ai(FindingCode.DMARC_FAIL, 1L, "quote"))
                .isInstanceOf(IllegalArgumentException.class);
    }

    // ---------- Combination floors ----------

    @Test
    void sensitiveRequestWithMismatchedReplyToIsAtLeastMedium() {
        // The reported false negative: payroll fraud asking for bank details, replies going elsewhere
        RiskAssessment result = riskPolicy.assess(List.of(
                Finding.system(FindingCode.REPLY_TO_MISMATCH, 1L, "Reply-To differs"),
                Finding.ai(FindingCode.PAYMENT_REQUEST, 2L, "reply with your bank account number")),
                allSucceeded());

        assertThat(result.riskScore()).isEqualTo(40);
        assertThat(result.riskLevel()).isEqualTo(RiskLevel.MEDIUM);
        assertThat(result.floorApplied()).isTrue();
        assertThat(result.floorReason()).isEqualTo("sensitive request with a mismatched sender identity");
    }

    @Test
    void credentialRequestBehindDeceptiveLinkIsAtLeastMedium() {
        RiskAssessment result = riskPolicy.assess(List.of(
                Finding.system(FindingCode.LINK_TEXT_MISMATCH, 1L, "Link text differs"),
                Finding.ai(FindingCode.CREDENTIAL_REQUEST, 2L, "verify your account")),
                allSucceeded());

        assertThat(result.riskScore()).isEqualTo(40);
        assertThat(result.floorReason()).isEqualTo("credential request behind a deceptive link");
    }

    @Test
    void aiFindingsAloneNeverTriggerAFloor() {
        RiskAssessment result = riskPolicy.assess(List.of(
                Finding.ai(FindingCode.PAYMENT_REQUEST, 2L, "send the payment"),
                Finding.ai(FindingCode.CREDENTIAL_REQUEST, 2L, "verify your account"),
                Finding.ai(FindingCode.BRAND_IMPERSONATION, 2L, "PayPal Security")),
                allSucceeded());

        assertThat(result.riskScore()).isEqualTo(15); // capped
        assertThat(result.riskLevel()).isEqualTo(RiskLevel.LOW);
        assertThat(result.floorApplied()).isFalse();
        assertThat(result.floorReason()).isNull();
    }

    @Test
    void javaSignalAloneDoesNotTriggerACombination() {
        RiskAssessment result = riskPolicy.assess(List.of(
                Finding.system(FindingCode.REPLY_TO_MISMATCH, 1L, "Reply-To differs")),
                allSucceeded());

        assertThat(result.riskScore()).isEqualTo(10);
        assertThat(result.floorApplied()).isFalse();
    }

    @Test
    void reputationFloorWinsOverCombinations() {
        RiskAssessment result = riskPolicy.assess(List.of(
                Finding.system(FindingCode.REPLY_TO_MISMATCH, 1L, "Reply-To differs"),
                Finding.ai(FindingCode.PAYMENT_REQUEST, 2L, "reply with your bank account number"),
                Finding.system(FindingCode.MALICIOUS_REPUTATION, 3L, "14 of 94 vendors")),
                allSucceeded());

        assertThat(result.riskScore()).isEqualTo(70);
        assertThat(result.riskLevel()).isEqualTo(RiskLevel.HIGH);
        assertThat(result.floorReason()).isEqualTo("malicious reputation");
    }

    @Test
    void combinationStillCountsWhenACriticalCheckFailed() {
        Map<RequiredCheck, CheckStatus> reputationFailed = with(RequiredCheck.REPUTATION, CheckStatus.FAILED);

        // Corroborated combination: strong evidence still counts even if we could not ask about reputation
        RiskAssessment withCombination = riskPolicy.assess(List.of(
                Finding.system(FindingCode.REPLY_TO_MISMATCH, 1L, "Reply-To differs"),
                Finding.ai(FindingCode.PAYMENT_REQUEST, 2L, "reply with your bank account number")),
                reputationFailed);

        assertThat(withCombination.riskLevel()).isEqualTo(RiskLevel.MEDIUM);
        assertThat(withCombination.riskScore()).isEqualTo(40);
        assertThat(withCombination.coverage()).isEqualTo(Coverage.PARTIAL);
        assertThat(withCombination.failedChecks()).containsExactly("reputation");
        assertThat(withCombination.floorReason()).isEqualTo("sensitive request with a mismatched sender identity");

        // Same failed check without the combination: "no strong signals" may only mean "we could not look"
        RiskAssessment withoutCombination = riskPolicy.assess(List.of(
                Finding.system(FindingCode.REPLY_TO_MISMATCH, 1L, "Reply-To differs")),
                reputationFailed);

        assertThat(withoutCombination.riskLevel()).isEqualTo(RiskLevel.INCONCLUSIVE);
        assertThat(withoutCombination.riskScore()).isNull();
    }

    // ---------- Helpers ----------

    private static List<Finding> paypalSystemFindings() {
        return List.of(
                Finding.system(FindingCode.DMARC_FAIL, 101L, "DMARC fail"),
                Finding.system(FindingCode.REPLY_TO_MISMATCH, 101L, "Reply-To differs from From"),
                Finding.system(FindingCode.LINK_TEXT_MISMATCH, 102L, "Shows paypal.com, points to paypa1-secure.example"),
                Finding.system(FindingCode.YOUNG_DOMAIN, 104L, "Registered 4 days ago"),
                Finding.system(FindingCode.MALICIOUS_REPUTATION, 106L, "Flagged as malicious"));
    }

    private static Map<RequiredCheck, CheckStatus> allSucceeded() {
        Map<RequiredCheck, CheckStatus> statuses = new EnumMap<>(RequiredCheck.class);
        for (RequiredCheck check : RequiredCheck.values()) {
            statuses.put(check, CheckStatus.SUCCEEDED);
        }
        return statuses;
    }

    private static Map<RequiredCheck, CheckStatus> with(RequiredCheck check, CheckStatus status) {
        Map<RequiredCheck, CheckStatus> statuses = allSucceeded();
        statuses.put(check, status);
        return statuses;
    }
}
