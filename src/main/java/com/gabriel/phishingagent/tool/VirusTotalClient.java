package com.gabriel.phishingagent.tool;

import org.springframework.beans.factory.annotation.Value;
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
 The only class that talks to VirusTotal. Kept separate so tests can mock it.
 It asks VirusTotal about a domain or IP: it never visits them.
 */
@Component
public class VirusTotalClient {

    static final String BASE_URL = "https://www.virustotal.com/api/v3/";
    static final String DOMAINS = "domains";
    static final String IP_ADDRESSES = "ip_addresses";
    static final Duration TIMEOUT = Duration.ofSeconds(5);

    private final HttpClient http = HttpClient.newBuilder().connectTimeout(TIMEOUT).build();
    private final String apiKey;

    public VirusTotalClient(@Value("${app.virustotal.api-key:}") String apiKey) {
        this.apiKey = apiKey;
    }

    /*
     Returns the VirusTotal JSON, or empty if VirusTotal has never seen this domain or IP (HTTP 404).
     collection: DOMAINS or IP_ADDRESSES.
     id: the domain or IP, already validated by the caller.
     */
    public Optional<String> fetch(String collection, String id) {
        // Not fail-fast, like IPinfo. But reputation is critical: without a key every analysis is INCONCLUSIVE.
        if (apiKey == null || apiKey.isBlank()) {
            throw new IllegalStateException("VirusTotal API key is not configured (VIRUSTOTAL_API_KEY)");
        }

        HttpRequest request = HttpRequest.newBuilder(URI.create(BASE_URL + collection + "/" + id))
                .timeout(TIMEOUT)
                .header("x-apikey", apiKey)
                .header("Accept", "application/json")
                .GET()
                .build();
        try {
            HttpResponse<String> response = http.send(request, HttpResponse.BodyHandlers.ofString());
            return switch (response.statusCode()) {
                case 200 -> Optional.of(response.body());
                case 404 -> Optional.empty();
                case 429 -> throw new IllegalStateException(
                        "VirusTotal rate limit reached (HTTP 429): the free API allows 4 requests per minute");
                default -> throw new IllegalStateException(
                        "VirusTotal returned HTTP " + response.statusCode() + " for " + id);
            };
        } catch (IOException ex) {
            throw new UncheckedIOException("VirusTotal request failed for " + id, ex);
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("VirusTotal request was interrupted", ex);
        }
    }
}