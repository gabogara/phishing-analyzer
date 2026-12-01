package com.gabriel.phishingagent.service;

import com.gabriel.phishingagent.service.DomainTarget.Source;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class DomainTargetTest {

    @Test
    void linkHostWins() {
        assertThat(DomainTarget.choose("login.paypa1.com", "paypa1-help.com", "paypal.com"))
                .contains(new DomainTarget("login.paypa1.com", Source.LINK));
    }

    @Test
    void replyToIsUsedWhenThereAreNoLinks() {
        assertThat(DomainTarget.choose(null, "payroll-update.com", "company.com"))
                .contains(new DomainTarget("payroll-update.com", Source.REPLY_TO));
    }

    @Test
    void fromIsTheLastOption() {
        assertThat(DomainTarget.choose(null, null, "company.com"))
                .contains(new DomainTarget("company.com", Source.FROM));
    }

    @Test
    void missingAndUnknownValuesAreSkipped() {
        assertThat(DomainTarget.choose(null, "unknown", "  ")).isEmpty();
    }
}