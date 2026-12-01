package com.gabriel.phishingagent.tool;

import org.springframework.stereotype.Component;

import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.time.Duration;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/*
 Turns a domain name into its IPv4 addresses. Only DNS: it never connects to the site.
 Kept separate so tests can mock it and never make real DNS queries.
 */
@Component
public class DnsResolver {

    static final Duration TIMEOUT = Duration.ofSeconds(3);

    public List<String> resolveIpv4(String host) {
        // InetAddress has no timeout option, so the lookup runs in the background and we wait at most TIMEOUT
        CompletableFuture<InetAddress[]> lookup = CompletableFuture.supplyAsync(() -> {
            try {
                return InetAddress.getAllByName(host);
            } catch (UnknownHostException ex) {
                throw new CompletionException(ex);
            }
        });

        try {
            InetAddress[] addresses = lookup.get(TIMEOUT.toMillis(), TimeUnit.MILLISECONDS);
            return Arrays.stream(addresses)
                    .filter(address -> address instanceof Inet4Address)
                    .map(address -> address.getHostAddress())
                    .toList();
        } catch (TimeoutException ex) {
            lookup.cancel(true);
            throw new IllegalStateException("DNS lookup timed out for " + host);
        } catch (ExecutionException ex) {
            throw new IllegalStateException("DNS lookup failed for " + host + ": " + ex.getCause().getMessage(),
                    ex.getCause());
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("DNS lookup was interrupted", ex);
        }
    }
}