package com.gabriel.phishingagent.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.time.Clock;

/*
 A single source of "now" for the app. Tests replace it with a fixed clock,
 so date calculations (like domain age) are predictable.
 */
@Configuration
public class ClockConfig {

    @Bean
    public Clock clock() {
        return Clock.systemUTC();
    }
}