# Phishing Analyzer

![Java 21](https://img.shields.io/badge/Java-21-orange)
![Spring Boot 4.2](https://img.shields.io/badge/Spring%20Boot-4.2-6DB33F)
![PostgreSQL 16](https://img.shields.io/badge/PostgreSQL-16-336791)
![Claude](https://img.shields.io/badge/AI-Claude-D97757)

A Spring Boot REST API that analyzes a suspicious email (`.eml`) and returns an **explainable phishing risk assessment**: a level, a rules-based score, the coverage of the analysis, and every piece of evidence behind the result.

**Java investigates and decides. The AI interprets, and Java verifies it.** Claude reads the evidence and points out what the email asks for, backed by exact quotes. Fixed Java rules make the final decision, and the AI can never lower it. Every step is stored and returned, so any result can be audited.

> [!IMPORTANT]
> This is a **risk assessment, not proof of fraud**. A LOW result does not mean an email is safe.

**Contents:** [Quick start](#quick-start) · [Why this design](#why-this-design) · [How it works](#how-it-works) · [Data model](#data-model) · [Web page](#web-page) · [API](#api) · [Configuration](#configuration) · [Evaluation](#evaluation) · [Limitations and roadmap](#limitations-and-roadmap) · [Documentation](#documentation)

---

## Quick start

**Prerequisites:** Java 21, Docker, and API keys for Anthropic, IPinfo Lite and VirusTotal (free tiers are enough).

```bash
cp .env.example .env                 # fill in the values (see Configuration)
docker compose up -d                 # PostgreSQL 16 on 127.0.0.1:5433
./mvnw spring-boot:run               # Flyway creates the schema on first start

curl -s -H "X-API-Key: $APP_API_KEY" \
  -F "file=@src/test/resources/emails/no-link-reply-to.eml" \
  http://localhost:8080/api/analyses
```

Or open `http://localhost:8080/` in a browser, paste the API key and upload a `.eml` file (see [Web page](#web-page)).

Run the tests with `./mvnw test`. External services are mocked, so tests never touch the network or cost money.

---

## Why this design

Attackers now use AI to write convincing emails, so **the wording of an email is no longer a reliable signal on its own**. This project focuses on what an attacker cannot easily fake:

- **Technical signals:** sender authentication (SPF, DKIM, DMARC), mismatched sender identities, deceptive links.
- **External evidence:** how old the domain is, where it is hosted, and whether security vendors have already reported it.
- **Content, verified:** the AI identifies requests for credentials or payments, but each finding must quote the email exactly, and Java checks the quote.

Many fraud attempts contain no links at all and simply ask the victim to reply with bank details (Business Email Compromise). In those cases the system investigates the Reply-To domain instead.

### Key design decisions

| Decision | Why | Trade-off |
|---|---|---|
| **Deterministic rules decide; the AI only proposes** | Results are reproducible, testable and explainable | The AI can add at most 15 points, so subtle content-only fraud may stay LOW |
| **The AI never sees the score or the level** | Its explanation cannot contradict or anchor on the decision | The AI has less context |
| **Every check is persisted as a `tool_call`** | Full audit trail: what each check saw, whether it worked and how long it took | More rows per analysis |
| **One domain investigated per email** | Bounded cost and latency, respects external rate limits | Secondary suspicious domains are not checked |
| **Failures degrade, never crash** | A failed check marks coverage PARTIAL; a failed AI call falls back to the Java decision | Results can be INCONCLUSIVE |

---

## How it works

### Checks

Six checks run on every email. Each one is saved as a `tool_call`: what it received, what it returned, whether it worked and how long it took.

| Check | What it does | Critical | External call |
|---|---|:---:|---|
| `headerAnalysis` | Reads SPF/DKIM/DMARC results; compares From, Reply-To, Return-Path and display name | Yes | None |
| `extractLinks` | Finds every link without visiting it, unwraps Outlook SafeLinks, flags deceptive text, shorteners, IP hosts and punycode | Yes | None |
| `bodyText` | Converts the body to clean plain text (max 2,000 chars) for the AI and the quote validator | No | None |
| `rdapLookup` | Domain registration date; flags domains younger than 30 days | No | rdap.org |
| `ipInfo` | Resolves the domain and reports hosting company and country | No | DNS, IPinfo Lite |
| `reputation` | Security vendor verdicts; flags 2 or more malicious detections | Yes | VirusTotal |

### Findings

A **finding** is one suspicious signal with a code, a source and fixed points. Every finding points to the tool call that produced it, so it can be traced back to the raw evidence.

- **Java findings** come directly from the checks, for example `DMARC_FAIL`, `REPLY_TO_MISMATCH`, `LINK_TEXT_MISMATCH`, `YOUNG_DOMAIN` or `MALICIOUS_REPUTATION`.
- **AI findings** describe what the email asks for: `BRAND_IMPERSONATION`, `CREDENTIAL_REQUEST` or `PAYMENT_REQUEST`. Each one must include an exact quote, and Java validates it before it counts.
- AI findings that fail validation are not lost: they are returned as **discarded**, with the reason.

### Scoring in short

- Each finding has fixed points (for example, `DMARC_FAIL` 15, `LINK_TEXT_MISMATCH` 20, `YOUNG_DOMAIN` 20). Each code counts once.
- **The AI can add at most 15 points** and can never subtract.
- **Levels:** 0–39 LOW · 40–69 MEDIUM · 70–100 HIGH.
- **Floors** guarantee a minimum: a domain flagged by VirusTotal is always HIGH (70); a mismatched sender or deceptive link **plus** a validated credential or payment request is at least MEDIUM (40).
- **Coverage** is FULL or PARTIAL. If a critical check fails and nothing was found, the result is **INCONCLUSIVE** instead of LOW: "no signals" may only mean "we could not look".

Full rules: [docs/risk-policy.md](docs/risk-policy.md).

### AI safeguards in short

- The AI may only propose **3 codes**: `BRAND_IMPERSONATION`, `CREDENTIAL_REQUEST`, `PAYMENT_REQUEST`.
- Every finding must cite a tool call of this analysis, and **its quote must appear literally in that evidence**. Otherwise it is discarded and kept with its reason.
- The email is treated as **data, never instructions**: it is wrapped in a random boundary per analysis to resist prompt injection.
- If the AI fails or times out, **the analysis still completes** with the Java decision.

Quote validation proves provenance, not meaning. Details: [docs/security.md](docs/security.md).

### Analysis flow

![Analysis flow: from the uploaded .eml to the saved result](docs/images/analysis-flow.png)

---

## Data model

Two tables: one row per analyzed email, and one row per check that ran on it.

![Data model: analysis and tool_call](docs/images/data-model.jpg)

Full schema: [V1__create_initial_schema.sql](src/main/resources/db/migration/V1__create_initial_schema.sql).

---

## Web page

A simple page at `/` lets someone without Postman upload a `.eml` file and read the result: the level, the score, each finding with its evidence, the Java decision, the AI explanation, the AI suggestions that Java rejected, and every tool call.

![Web page: a MEDIUM result with two Java findings and one validated AI finding](docs/images/web-page.png)

- **The API key is typed in the page and never stored.** It stays in memory only while the page is open and is sent only in the `X-API-Key` header.
- **The page is public; the API is not.** `ApiKeyFilter` protects `/api/**` only, so the page can load before the key is entered.
- **Email content is shown as plain text.** The subject, quotes and AI explanation may come from an attacker, so the page never renders them as HTML.
- **No build step:** plain HTML, CSS and JavaScript in [src/main/resources/static](src/main/resources/static), served by Spring Boot from the same origin as the API.

---

## API

All `/api` endpoints require `X-API-Key: <your key>`. Errors use RFC 9457 `ProblemDetail` and never include stack traces.

| Method | Path | Description |
|---|---|---|
| `POST` | `/api/analyses` | Upload a `.eml` file (multipart field `file`, up to 5 MB). Returns `201 Created` with the full analysis |
| `GET` | `/api/analyses?page=0&size=20` | History, newest first |
| `GET` | `/api/analyses/{id}` | Full analysis, including every tool call in order |
| `GET` | `/actuator/health` | Public health check |

Example response (abbreviated):

```json
{
  "status": "COMPLETED",
  "riskLevel": "MEDIUM",
  "riskScore": 40,
  "coverage": "PARTIAL",
  "findings": {
    "valid": [
      { "code": "REPLY_TO_MISMATCH", "source": "SYSTEM", "points": 10 },
      { "code": "PAYMENT_REQUEST", "source": "AI", "points": 10,
        "quote": "reply to this email with your\nbank account number and routing number" }
    ],
    "floorReason": "sensitive request with a mismatched sender identity"
  },
  "summary": "Risk MEDIUM (40 points): 10 from Java checks, 10 from the AI, raised to the minimum for: ...",
  "toolCalls": ["..."]
}
```

---

## Configuration

Copy `.env.example` to `.env` (ignored by Git).

| Variable | Required | Description |
|---|:---:|---|
| `DB_URL` | Yes | JDBC URL, e.g. `jdbc:postgresql://localhost:5433/phishing_agent` |
| `DB_NAME` | Yes (local) | Database name used by Docker Compose |
| `DB_USER` / `DB_PASSWORD` | Yes | Database credentials |
| `APP_API_KEY` | Yes | Key clients send in `X-API-Key`. Generate with `openssl rand -hex 32` |
| `ANTHROPIC_API_KEY` | Yes | Claude API key |
| `ANTHROPIC_MODEL` | No | Defaults to `claude-sonnet-5-5` |
| `IPINFO_TOKEN` | No | Without it, `ipInfo` fails and coverage is PARTIAL |
| `VIRUSTOTAL_API_KEY` | No | Without it, `reputation` (critical) fails |

The app does not start without `APP_API_KEY` or `ANTHROPIC_API_KEY`. Deployment: [docs/deployment.md](docs/deployment.md) (CloudFront + Elastic Beanstalk + RDS).

---

## Evaluation

Tested on **11 real phishing samples** from [phishing_pot](https://github.com/rf-peixoto/phishing_pot) and **4 synthetic legitimate emails**, with expected labels written down before running.

| Group | Result |
|---|---|
| Phishing and fraud | **3 of 5 detected** (HIGH), all through external evidence on the real destination |
| Legitimate | **4 of 4 LOW, zero false positives** |
| Spam | Casino spam stays LOW; spam whose destination is reported reaches HIGH |
| Coverage | 7 of 11 samples PARTIAL because their domains were taken down, reported instead of a misleading LOW |

**The first run found a real bug:** Outlook SafeLinks wrapped 10 of 11 samples, so the system was investigating Microsoft's wrapper instead of the real destination, and every one was HIGH for the wrong reason. Unwrapping SafeLinks fixed it without changing any scoring rule.

Full results per sample: [docs/evaluation.md](docs/evaluation.md).

---

## Limitations and roadmap

**Known limitations**

- **Phishing on trusted platforms** (for example `run.app`) looks old and clean to RDAP and VirusTotal.
- **One domain per analysis:** secondary suspicious domains are not investigated.
- **The AI is not deterministic:** almost identical emails can get different AI findings.
- **Headers are declared data:** authentication results are read from `Authentication-Results`, not computed.
- **VirusTotal free tier** allows 4 requests per minute; bursts can make the result INCONCLUSIVE.
- **HTTPS ends at CloudFront:** the browser connects over HTTPS, but CloudFront reaches Elastic Beanstalk over HTTP, and the Elastic Beanstalk URL still answers over HTTP. Use only the CloudFront URL.

**Roadmap**

- [ ] Detect duplicate uploads by SHA-256 and return the existing analysis
- [ ] An AI agent that chooses additional domains to investigate
- [ ] Unwrap more URL rewriters (Proofpoint, Mimecast) and use the Public Suffix List
- [x] Simple web interface
- [x] HTTPS in the deployed environment (CloudFront)

---

## Documentation

| Document | Contents |
|---|---|
| [docs/risk-policy.md](docs/risk-policy.md) | Every finding and its points, floors, coverage and INCONCLUSIVE |
| [docs/security.md](docs/security.md) | AI safeguards, the 8 validation rules, security measures, data sent to external services |
| [docs/evaluation.md](docs/evaluation.md) | Methodology, the SafeLinks bug and its fixes, results per sample |
| [docs/deployment.md](docs/deployment.md) | AWS setup: CloudFront, Elastic Beanstalk, RDS, networking and secrets |

**Planning:** project board on [Trello](https://trello.com/b/lUjVQQb0/phishing-detector).

---

## Tech stack

Java 21 · Spring Boot 4.2 · PostgreSQL 16 · Flyway · Jakarta Mail · jsoup · LangChain4j + Anthropic Claude · JUnit 5 · Mockito · Docker Compose · AWS CloudFront, Elastic Beanstalk and RDS

## Acknowledgements

IP data powered by [IPinfo](https://ipinfo.io) · Domain reputation from [VirusTotal](https://www.virustotal.com) (public API, non-commercial use) · Registration data from [rdap.org](https://rdap.org) · Phishing samples from [phishing_pot](https://github.com/rf-peixoto/phishing_pot)
