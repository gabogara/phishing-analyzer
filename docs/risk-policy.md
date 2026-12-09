# Risk policy

`RiskPolicy` turns findings into a score, a level and a coverage. It is plain Java: no network, no AI, no database. The score is a **heuristic rules score, not a probability**. Rules are versioned (`rulesVersion` is stored with every analysis).

`RiskPolicy` runs twice per analysis:

1. **Base decision:** Java findings only. It is the final result if the AI is unavailable.
2. **Final decision:** Java findings plus the AI findings that passed validation.

## Findings and points

| Finding | Source | Points |
|---|---|---:|
| `DMARC_FAIL` | Java | 15 |
| `SPF_FAIL` (fail or softfail) | Java | 10 |
| `DKIM_FAIL` | Java | 10 |
| `REPLY_TO_MISMATCH` | Java | 10 |
| `RETURN_PATH_MISMATCH` | Java | 5 |
| `DISPLAY_NAME_SPOOFING` | Java | 15 |
| `LINK_TEXT_MISMATCH` | Java | 20 |
| `URL_SHORTENER` | Java | 10 |
| `IP_AS_HOST` | Java | 15 |
| `PUNYCODE_DOMAIN` | Java | 15 |
| `YOUNG_DOMAIN` (registered less than 30 days ago) | Java | 20 |
| `MALICIOUS_REPUTATION` (2 or more vendors on VirusTotal) | Java | 0, floor of 70 |
| `BRAND_IMPERSONATION` | AI | 10 |
| `CREDENTIAL_REQUEST` | AI | 10 |
| `PAYMENT_REQUEST` | AI | 10 |

- Each code counts **once**: five deceptive links are one signal, not five. Every individual piece of evidence is still kept.
- **AI points are capped at 15**, and the AI can never subtract points.
- `score = min(max(systemPoints + aiPoints, highestFloor), 100)`

## Levels

| Score | Level |
|---|---|
| 0–39 | LOW |
| 40–69 | MEDIUM |
| 70–100 | HIGH |

## Floors

A floor is a minimum score. The highest applicable floor wins, and the result records **why** it was applied (`floorReason`).

| Condition | Floor | Reason |
|---|---|---|
| `MALICIOUS_REPUTATION` | 70 (HIGH) | Security vendors already reported the domain |
| `REPLY_TO_MISMATCH` or `DISPLAY_NAME_SPOOFING` **plus** a validated `PAYMENT_REQUEST` or `CREDENTIAL_REQUEST` | 40 (MEDIUM) | Sensitive request with a mismatched sender identity |
| `LINK_TEXT_MISMATCH` **plus** a validated `CREDENTIAL_REQUEST` | 40 (MEDIUM) | Credential request behind a deceptive link |

Combination floors always need **a Java signal and a validated AI finding**. An AI interpretation alone never triggers a floor, and a combination alone never reaches HIGH.

**Example:** a payroll fraud email with no links. Java finds `REPLY_TO_MISMATCH` (10) and the AI finds a validated `PAYMENT_REQUEST` (10). The raw score is 20 (LOW), but the first combination applies, so the result is **MEDIUM 40** with `floorApplied: true`.

## Coverage and INCONCLUSIVE

Every required check ends as **succeeded**, **failed** or **not applicable** (for example, a domain lookup on a reserved `.example` domain or a private IP). A check that never ran counts as failed.

- **FULL:** every required and applicable check worked. It does not mean the email is safe.
- **PARTIAL:** at least one required check failed. The response lists what was missing.
- **INCONCLUSIVE:** a critical check (`headerAnalysis`, `extractLinks`, `reputation`) failed and the result would be LOW. "No signals" may only mean "we could not look", so no score is given. Strong evidence (MEDIUM or HIGH) still counts.

## Three layers, kept separate

| Layer | Where | What it is |
|---|---|---|
| **Evidence** | `tool_call` rows | Raw output of each check: data, never interpretation |
| **Interpretation** | `analysis.findings` (JSON) | Java findings, validated AI findings, and discarded AI findings with their reasons |
| **Decision** | `analysis.risk_score`, `risk_level`, `coverage` | Computed only by `RiskPolicy` |
