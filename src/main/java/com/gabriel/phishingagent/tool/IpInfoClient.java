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

/*
 The only class that talks to IPinfo Lite. 
 Kept separate so tests can mock it.
 It asks IPinfo about an IP address: it never connects to that IP.
 */
@Component
public class IpInfoClient {

    static final String BASE_URL = "https://api.ipinfo.io/lite/";
    static final Duration TIMEOUT = Duration.ofSeconds(5);

    private final HttpClient http = HttpClient.newBuilder().connectTimeout(TIMEOUT).build();
    private final String token;

    public IpInfoClient(@Value("${app.ipinfo.token:}") String token) {
        this.token = token;
    }

    /* Returns the IPinfo JSON for the IP. Any problem is an exception, so the check is FAILED. */
    public String fetch(String ip) {
        // Not fail-fast: ipInfo is not critical. Without a token the check fails and coverage becomes PARTIAL.
        if (token == null || token.isBlank()) {
            throw new IllegalStateException("IPinfo token is not configured (IPINFO_TOKEN)");
        }

        HttpRequest request = HttpRequest.newBuilder(URI.create(BASE_URL + ip))
                .timeout(TIMEOUT)
                // Token in a header, not in the URL: URLs often end up in logs
                .header("Authorization", "Bearer " + token)
                .header("Accept", "application/json")
                .GET()
                .build();
        try {
            HttpResponse<String> response = http.send(request, HttpResponse.BodyHandlers.ofString());
            if (response.statusCode() != 200) {
                throw new IllegalStateException("IPinfo returned HTTP " + response.statusCode() + " for " + ip);
            }
            return response.body();
        } catch (IOException ex) {
            throw new UncheckedIOException("IPinfo request failed for " + ip, ex);
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("IPinfo request was interrupted", ex);
        }
    }
}