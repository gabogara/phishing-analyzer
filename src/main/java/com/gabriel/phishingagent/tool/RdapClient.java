package com.gabriel.phishingagent.tool;

import org.springframework.stereotype.Component;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Optional;

/*
 The only class that talks to rdap.org. Kept separate so tests can mock it
 and never reach the internet.
 It asks the domain registry about a domain: it never visits the domain itself.
 */
@Component
public class RdapClient {

    static final String BASE_URL = "https://rdap.org/domain/";
    static final Duration TIMEOUT = Duration.ofSeconds(5);

    // rdap.org answers with a redirect to the registry of each TLD, so redirects must be followed
    private final HttpClient http = HttpClient.newBuilder()
            .connectTimeout(TIMEOUT)
            .followRedirects(HttpClient.Redirect.NORMAL)
            .build();

    /*
     Returns the RDAP JSON for the domain, or empty if the registry does not know it (HTTP 404).
     Any other problem (timeout, HTTP 429, HTTP 500...) is an exception, so the check is FAILED.
     */
    public Optional<String> fetchDomain(String domain) {
        HttpRequest request = HttpRequest.newBuilder(URI.create(BASE_URL + domain))
                .timeout(TIMEOUT)
                .header("Accept", "application/rdap+json")
                .GET()
                .build();
        try {
            HttpResponse<String> response = http.send(request, HttpResponse.BodyHandlers.ofString());
            if (response.statusCode() == 404) {
                return Optional.empty();
            }
            if (response.statusCode() != 200) {
                throw new IllegalStateException("RDAP returned HTTP " + response.statusCode() + " for " + domain);
            }
            return Optional.of(response.body());
        } catch (IOException ex) {
            throw new UncheckedIOException("RDAP request failed for " + domain, ex);
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("RDAP request was interrupted", ex);
        }
    }
}