package com.gabriel.phishingagent.controller;

import com.gabriel.phishingagent.ai.ClaudeClient;
import com.gabriel.phishingagent.config.ApiKeyFilter;
import com.gabriel.phishingagent.tool.DnsResolver;
import com.gabriel.phishingagent.tool.IpInfoClient;
import com.gabriel.phishingagent.tool.RdapClient;
import com.gabriel.phishingagent.tool.VirusTotalClient;

import com.jayway.jsonpath.JsonPath;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.core.io.ClassPathResource;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.matchesPattern;
import static org.hamcrest.Matchers.startsWith;
import static org.hamcrest.Matchers.not;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.when;
import static org.hamcrest.Matchers.containsInAnyOrder;
import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.containsString;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.forwardedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/*
 Full flow with the real database: upload -> parse -> analysis saved -> response.
 External services (RDAP, DNS, IPinfo, VirusTotal, Claude) are mocked: tests never touch the network.
 @Transactional rolls everything back after each test.
 */

@SpringBootTest
@AutoConfigureMockMvc
@Transactional
@TestPropertySource(properties = "app.security.api-key=" + EmailAnalysisFlowTest.API_KEY)
class EmailAnalysisFlowTest {

    static final String API_KEY = "test-key";

    @Autowired
    private MockMvc mockMvc;

    @MockitoBean
    private RdapClient rdapClient;

    @MockitoBean
    private DnsResolver dnsResolver;

    @MockitoBean
    private IpInfoClient ipInfoClient;

    @MockitoBean
    private VirusTotalClient virusTotalClient;

    @MockitoBean
    private ClaudeClient claudeClient;

    @Test
    void validEmailIsAnalyzedAndSaved() throws Exception {
        byte[] content = new ClassPathResource("emails/simple-phishing.eml").getContentAsByteArray();
        MockMultipartFile file = new MockMultipartFile("file", "simple-phishing.eml", "message/rfc822", content);

        mockMvc.perform(multipart("/api/analyses").file(file).header(ApiKeyFilter.HEADER_NAME, API_KEY))
                .andExpect(status().isCreated())
                .andExpect(header().string("Location", startsWith("/api/analyses/")))
                .andExpect(jsonPath("$.status").value("COMPLETED"))
                .andExpect(jsonPath("$.subject").value("Your account has been suspended"))
                .andExpect(jsonPath("$.sha256").value(matchesPattern("[0-9a-f]{64}")))

                // The .example host cannot be investigated: rdapLookup, ipInfo and reputation are not applicable
                .andExpect(jsonPath("$.riskLevel").value("LOW"))
                .andExpect(jsonPath("$.riskScore").value(10))
                .andExpect(jsonPath("$.coverage").value("FULL"))
                .andExpect(jsonPath("$.findings.valid[0].code").value("REPLY_TO_MISMATCH"))
                .andExpect(jsonPath("$.findings.limitations", hasSize(0)))
                .andExpect(jsonPath("$.findings.notApplicable", hasItem(containsString("reputation"))))
                .andExpect(jsonPath("$.findings.notApplicable", hasItem(containsString("rdapLookup"))))
                .andExpect(jsonPath("$.findings.notApplicable", hasItem(containsString("ipInfo"))))
                .andExpect(jsonPath("$.toolCalls", hasSize(3)))
                .andExpect(jsonPath("$.toolCalls[0].toolName").value("headerAnalysis"))
                .andExpect(jsonPath("$.toolCalls[1].toolName").value("extractLinks"))
                .andExpect(jsonPath("$.toolCalls[2].toolName").value("bodyText"))
                .andExpect(jsonPath("$.toolCalls[2].success").value(true));
    }

    @Test
    void rejectsWrongExtension() throws Exception {
        MockMultipartFile file = new MockMultipartFile("file", "invoice.pdf", "application/pdf",
                "From: a@example.com\n\nBody".getBytes(StandardCharsets.UTF_8));

        mockMvc.perform(multipart("/api/analyses").file(file).header(ApiKeyFilter.HEADER_NAME, API_KEY))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.title").value("Invalid email file"))
                .andExpect(jsonPath("$.detail").value("Only .eml files are accepted"));
    }

    @Test
    void rejectsEmptyFile() throws Exception {
        MockMultipartFile file = new MockMultipartFile("file", "empty.eml", "message/rfc822", new byte[0]);

        mockMvc.perform(multipart("/api/analyses").file(file).header(ApiKeyFilter.HEADER_NAME, API_KEY))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.detail").value("The file is empty"));
    }

    @Test
    void rejectsFileWithoutEmailHeaders() throws Exception {
        MockMultipartFile file = new MockMultipartFile("file", "notes.eml", "message/rfc822",
                "just some random text\n".getBytes(StandardCharsets.UTF_8));

        mockMvc.perform(multipart("/api/analyses").file(file).header(ApiKeyFilter.HEADER_NAME, API_KEY))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.title").value("Invalid email file"));
    }

    @Test
    void webPageIsPublicWithoutApiKey() throws Exception {
        // The API key filter only protects /api/**: the page must load so the user can type the key
        mockMvc.perform(get("/"))
                .andExpect(status().isOk())
                .andExpect(forwardedUrl("index.html"));

        mockMvc.perform(get("/index.html"))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString("id=\"analyzeBtn\"")));

        mockMvc.perform(get("/css/styles.css"))
                .andExpect(status().isOk());

        mockMvc.perform(get("/js/app.js"))
                .andExpect(status().isOk());
    }

    @Test
    void htmlEmailProducesLinkFindings() throws Exception {
        byte[] content = new ClassPathResource("emails/html-phishing.eml").getContentAsByteArray();
        MockMultipartFile file = new MockMultipartFile("file", "html-phishing.eml", "message/rfc822", content);

        mockMvc.perform(multipart("/api/analyses").file(file).header(ApiKeyFilter.HEADER_NAME, API_KEY))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.findings.valid[*].code",
                        containsInAnyOrder("LINK_TEXT_MISMATCH", "URL_SHORTENER")))
                .andExpect(jsonPath("$.findings.systemPoints").value(30));
    }

    @Test
    void oldDomainIsCheckedWithoutFindings() throws Exception {
        when(dnsResolver.resolveIpv4("www.wikipedia.org")).thenReturn(List.of("198.35.26.96"));
        when(ipInfoClient.fetch("198.35.26.96")).thenReturn("""
                {"asn":"AS14907","as_name":"Wikimedia Foundation Inc.","as_domain":"wikimedia.org",
                 "country_code":"US","country":"United States"}
                """);
        when(rdapClient.fetchDomain("wikipedia.org"))
                .thenReturn(Optional.of(rdap(Instant.now().minus(Duration.ofDays(9_000)))));

        byte[] content = new ClassPathResource("emails/legit-link.eml").getContentAsByteArray();
        MockMultipartFile file = new MockMultipartFile("file", "legit-link.eml", "message/rfc822", content);

        mockMvc.perform(multipart("/api/analyses").file(file).header(ApiKeyFilter.HEADER_NAME, API_KEY))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.toolCalls", hasSize(6)))
                .andExpect(jsonPath("$.toolCalls[3].toolName").value("rdapLookup"))
                .andExpect(jsonPath("$.toolCalls[3].input", containsString("\"host\":\"www.wikipedia.org\"")))
                .andExpect(jsonPath("$.toolCalls[3].input", containsString("\"chosenFrom\":\"LINK\"")))
                .andExpect(jsonPath("$.toolCalls[3].success").value(true))
                .andExpect(jsonPath("$.toolCalls[4].toolName").value("ipInfo"))
                .andExpect(jsonPath("$.toolCalls[4].success").value(true))
                .andExpect(jsonPath("$.toolCalls[5].toolName").value("reputation"))
                .andExpect(jsonPath("$.toolCalls[5].success").value(true))
                .andExpect(jsonPath("$.riskLevel").value("LOW"))
                .andExpect(jsonPath("$.coverage").value("FULL"))
                .andExpect(jsonPath("$.findings.valid[*].code", not(hasItem("YOUNG_DOMAIN"))));
    }

    @Test
    void maliciousReputationForcesHighRisk() throws Exception {
        when(virusTotalClient.fetch("domains", "www.wikipedia.org")).thenReturn(Optional.of("""
                {"data": {"attributes": {
                  "last_analysis_stats": {"harmless": 60, "malicious": 14, "suspicious": 2, "undetected": 18, "timeout": 0}
                }}}
                """));

        byte[] content = new ClassPathResource("emails/legit-link.eml").getContentAsByteArray();
        MockMultipartFile file = new MockMultipartFile("file", "legit-link.eml", "message/rfc822", content);

        mockMvc.perform(multipart("/api/analyses").file(file).header(ApiKeyFilter.HEADER_NAME, API_KEY))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.riskLevel").value("HIGH"))
                .andExpect(jsonPath("$.riskScore").value(70))
                .andExpect(jsonPath("$.findings.floorApplied").value(true))
                .andExpect(jsonPath("$.findings.floorReason").value("malicious reputation"))
                .andExpect(jsonPath("$.summary", containsString("raised to the minimum for: malicious reputation.")))
                .andExpect(jsonPath("$.findings.valid[*].code", hasItem("MALICIOUS_REPUTATION")));
    }

    @Test
    void youngDomainProducesFindingEndToEnd() throws Exception {
        when(rdapClient.fetchDomain("wikipedia.org"))
                .thenReturn(Optional.of(rdap(Instant.now().minus(Duration.ofDays(5)))));

        byte[] content = new ClassPathResource("emails/legit-link.eml").getContentAsByteArray();
        MockMultipartFile file = new MockMultipartFile("file", "legit-link.eml", "message/rfc822", content);

        mockMvc.perform(multipart("/api/analyses").file(file).header(ApiKeyFilter.HEADER_NAME, API_KEY))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.toolCalls[3].toolName").value("rdapLookup"))
                .andExpect(jsonPath("$.findings.valid[*].code", hasItem("YOUNG_DOMAIN")));
    }

    @Test
    void emailWithoutLinksInvestigatesReplyToDomain() throws Exception {
        when(rdapClient.fetchDomain("payroll-update-zq7x.com"))
                .thenReturn(Optional.of(rdap(Instant.now().minus(Duration.ofDays(3)))));

        byte[] content = new ClassPathResource("emails/no-link-reply-to.eml").getContentAsByteArray();
        MockMultipartFile file = new MockMultipartFile("file", "no-link-reply-to.eml", "message/rfc822", content);

        mockMvc.perform(multipart("/api/analyses").file(file).header(ApiKeyFilter.HEADER_NAME, API_KEY))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.toolCalls[3].toolName").value("rdapLookup"))
                .andExpect(jsonPath("$.toolCalls[3].input", containsString("payroll-update-zq7x.com")))
                .andExpect(jsonPath("$.toolCalls[3].input", containsString("\"chosenFrom\":\"REPLY_TO\"")))
                .andExpect(jsonPath("$.findings.valid[*].code", hasItem("REPLY_TO_MISMATCH")))
                .andExpect(jsonPath("$.findings.valid[*].code", hasItem("YOUNG_DOMAIN")))
                .andExpect(jsonPath("$.riskLevel").value("LOW"))
                .andExpect(jsonPath("$.summary", containsString("Minor risk signals were found")));
    }

    @Test
    void payrollFraudIsNoLongerLow() throws Exception {
        // Regression test: a payroll fraud asking for bank details used to be LOW (20 points).
        // A validated AI request for bank details + a Java Reply-To mismatch is a corroborated combination.
        when(claudeClient.modelName()).thenReturn("claude-test");
        when(claudeClient.complete(anyString(), anyString())).thenAnswer(invocation -> """
                {"findings":[{"code":"PAYMENT_REQUEST","toolCallId":%s,
                  "quote":"reply to this email with your bank account number"}],
                 "explanation":"The email asks for bank details by reply."}
                """.formatted(bodyTextId(invocation.getArgument(1))));

        Long id = analyze("emails/no-link-reply-to.eml");

        mockMvc.perform(authorizedGet("/api/analyses/" + id))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.riskScore").value(40))           // raw 20, raised by the combination
                .andExpect(jsonPath("$.riskLevel").value("MEDIUM"))
                .andExpect(jsonPath("$.findings.systemPoints").value(10))
                .andExpect(jsonPath("$.findings.aiPoints").value(10))
                .andExpect(jsonPath("$.findings.floorApplied").value(true))
                .andExpect(jsonPath("$.findings.floorReason")
                        .value("sensitive request with a mismatched sender identity"))
                .andExpect(jsonPath("$.findings.valid[*].code", hasItem("REPLY_TO_MISMATCH")))
                .andExpect(jsonPath("$.findings.valid[?(@.code=='PAYMENT_REQUEST')].source", hasItem("AI")))
                .andExpect(jsonPath("$.findings.discarded", hasSize(0)))
                .andExpect(jsonPath("$.aiModel").value("claude-test"))
                .andExpect(jsonPath("$.summary", containsString(
                        "Risk MEDIUM (40 points): 10 from Java checks, 10 from the AI, "
                                + "raised to the minimum for: sensitive request with a mismatched sender identity.")))
                .andExpect(jsonPath("$.summary", containsString("AI explanation (interpretation, not verified evidence)")));
    }

    @Test
    void aiCannotUseJavaCodesOrInventQuotes() throws Exception {
        // The email HAS a Java Reply-To mismatch: if the invented CREDENTIAL_REQUEST counted,
        // it would trigger the combination and the score would be 40. Discarded findings never reach RiskPolicy.
        when(claudeClient.complete(anyString(), anyString())).thenAnswer(invocation -> """
                {"findings":[
                  {"code":"MALICIOUS_REPUTATION","toolCallId":%1$s,"quote":"bank account number"},
                  {"code":"CREDENTIAL_REQUEST","toolCallId":%1$s,"quote":"enter your password here"}],
                 "explanation":"Dangerous."}
                """.formatted(bodyTextId(invocation.getArgument(1))));

        Long id = analyze("emails/no-link-reply-to.eml");

        mockMvc.perform(authorizedGet("/api/analyses/" + id))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.riskScore").value(10))           // only the Java finding counts
                .andExpect(jsonPath("$.riskLevel").value("LOW"))        // no combination from discarded findings
                .andExpect(jsonPath("$.findings.floorApplied").value(false))
                .andExpect(jsonPath("$.findings.floorReason").doesNotExist())
                .andExpect(jsonPath("$.findings.aiPoints").value(0))
                .andExpect(jsonPath("$.findings.discarded[*].reason", hasItem("NOT_AN_AI_CODE")))
                .andExpect(jsonPath("$.findings.discarded[*].reason", hasItem("QUOTE_NOT_FOUND")));
    }

    @Test
    void paymentRequestWithoutJavaCorroborationStaysLow() throws Exception {
        // A legitimate email with no Reply-To mismatch. Even if the AI flags a "request" with a real quote,
        // there is no Java signal to corroborate it: only its capped points count, and no floor is applied.
        // It also shows that the validator proves where the words come from, not what they mean.
        when(claudeClient.complete(anyString(), anyString())).thenAnswer(invocation -> """
                {"findings":[{"code":"PAYMENT_REQUEST","toolCallId":%s,"quote":"This week's article is at"}],
                 "explanation":"A newsletter."}
                """.formatted(bodyTextId(invocation.getArgument(1))));

        Long id = analyze("emails/legit-link.eml");

        mockMvc.perform(authorizedGet("/api/analyses/" + id))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.riskLevel").value("LOW"))
                .andExpect(jsonPath("$.riskScore").value(10))           // AI points only, no floor
                .andExpect(jsonPath("$.findings.systemPoints").value(0))
                .andExpect(jsonPath("$.findings.aiPoints").value(10))
                .andExpect(jsonPath("$.findings.floorApplied").value(false))
                .andExpect(jsonPath("$.findings.floorReason").doesNotExist());
    }

    @Test
    void aiFailureKeepsTheJavaDecision() throws Exception {
        when(claudeClient.complete(anyString(), anyString()))
                .thenThrow(new IllegalStateException("simulated timeout"));

        Long id = analyze("emails/no-link-reply-to.eml");

        mockMvc.perform(authorizedGet("/api/analyses/" + id))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("COMPLETED"))
                .andExpect(jsonPath("$.riskScore").value(10))
                .andExpect(jsonPath("$.aiModel").doesNotExist())
                .andExpect(jsonPath("$.summary", containsString("AI review unavailable")))
                .andExpect(jsonPath("$.summary", not(containsString("simulated timeout"))));
    }

    /* Uploads an .eml from the test resources and returns the id of the created analysis. */
    private Long analyze(String resource) throws Exception {
        byte[] content = new ClassPathResource(resource).getContentAsByteArray();
        String filename = resource.substring(resource.lastIndexOf('/') + 1);
        MockMultipartFile file = new MockMultipartFile("file", filename, "message/rfc822", content);

        String body = mockMvc.perform(multipart("/api/analyses").file(file).header(ApiKeyFilter.HEADER_NAME, API_KEY))
                .andExpect(status().isCreated())
                .andReturn().getResponse().getContentAsString();
        return JsonPath.<Number>read(body, "$.id").longValue();
    }

    private static MockHttpServletRequestBuilder authorizedGet(String path) {
        return get(path).header(ApiKeyFilter.HEADER_NAME, API_KEY);
    }

    /* The mock reads the real bodyText id from the prompt, like Claude would. */
    private static String bodyTextId(String userMessage) {
        Matcher matcher = Pattern.compile("\\[tool call id=(\\d+) name=bodyText]").matcher(userMessage);
        assertThat(matcher.find()).isTrue();
        return matcher.group(1);
    }

    /* A minimal RDAP answer with only the registration date. */
    private static String rdap(Instant registeredAt) {
        return """
                {"objectClassName":"domain","events":[{"eventAction":"registration","eventDate":"%s"}]}
                """.formatted(registeredAt);
    }
}