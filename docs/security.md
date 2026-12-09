# Security, privacy and AI safeguards

## AI safeguards

The AI explains; Java decides. These controls live **outside** the AI:

| Control | What it prevents |
|---|---|
| **Closed list of AI codes** (`BRAND_IMPERSONATION`, `CREDENTIAL_REQUEST`, `PAYMENT_REQUEST`) | Invented codes, or a prompt injection making the AI report `MALICIOUS_REPUTATION` to force a HIGH |
| **The cited tool call must belong to this analysis and have succeeded** | Citing evidence from another email, or from a failed check |
| **Allowed evidence sources per code** (requests must cite `bodyText`; brand impersonation may also cite `headerAnalysis`) | Using, for example, a VirusTotal output as proof of a payment request |
| **The quote must appear inside ONE text value of that tool call** (whitespace and case tolerated, words never) | Hallucinated quotes, and quotes that join two unrelated fields |
| **Instructions and data in separate messages**, with the evidence wrapped in a **random boundary** per analysis | The email "closing" the evidence block to inject instructions |
| **The AI never receives the score or the level** | An explanation that contradicts the final result |
| **Discarded findings are kept with their reason** | Hidden AI behavior |
| **AI failures never fail the analysis** | The AI becoming a single point of failure |

### Validation rules

`AiFindingValidator` checks every AI finding in this order. The first rule that fails discards it with that reason:

1. `TOO_MANY_FINDINGS`: the finding comes after the first 10 in the answer.
2. `UNKNOWN_CODE`: the code does not exist.
3. `NOT_AN_AI_CODE`: the code belongs to Java.
4. `UNKNOWN_TOOL_CALL`: the cited tool call is not part of this analysis.
5. `NO_EVIDENCE`: the cited tool call failed or has no output.
6. `WRONG_EVIDENCE_SOURCE`: the code cannot cite that check.
7. `QUOTE_TOO_SHORT`: fewer than 8 characters.
8. `QUOTE_NOT_FOUND`: the quote is not inside one text value of the output.

### What quote validation proves, and what it does not

It proves **provenance**: the quoted words exist in the evidence. It does not prove they mean what the AI says ("We will never ask for your password" could still be quoted as a credential request). That risk is limited by the prompt, the 15-point cap, and floors that require a Java signal.

The AI explanation is shown **below** Java's summary and labeled *interpretation, not verified evidence*.

## Security

- **Suspicious URLs are never visited.** Links are parsed as text; SafeLinks are unwrapped by decoding the `url=` parameter.
- **Attachments are never opened or executed.**
- **The `.eml` file is never stored.** Only its SHA-256 fingerprint, the subject, the findings and the evidence are saved.
- **Every `/api/**` endpoint requires the `X-API-Key` header**, compared in constant time. Only `/actuator/health` is public. Each analysis costs money (AI and external APIs), so the API is not open.
- **Secrets live in environment variables** (`.env` locally, Elastic Beanstalk environment properties in AWS), never in the repository or the logs. External API tokens are sent in headers, never in URLs.
- **The database is private:** no public access; its security group only accepts the application's security group.
- **Errors never expose internals:** a single RFC 9457 `ProblemDetail` format, without stack traces.
- **Email text is untrusted:** any future UI must render it with `textContent`, never `innerHTML`.

## Data that leaves the application

| Service | What it receives | Note |
|---|---|---|
| rdap.org / domain registries | One domain | Public registration data |
| DNS | One domain | The attacker's DNS server may see that the domain was resolved (usually from your resolver, not your IP) |
| IPinfo Lite | One IP address | |
| VirusTotal | One domain or IP, **never a full URL** | Every indicator queried is added to VirusTotal's dataset. Full URLs could contain a victim's identifier, so they are never sent |
| Anthropic (Claude) | Header analysis, links and up to 2,000 characters of the email body | Use only synthetic or public samples |

Only synthetic emails and public samples ([phishing_pot](https://github.com/rf-peixoto/phishing_pot)) were used for development and evaluation, never personal emails.
