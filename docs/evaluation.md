# Evaluation

The evaluation used **11 real phishing samples** from [phishing_pot](https://github.com/rf-peixoto/phishing_pot) (`sample-10000`, `sample-12855` to `sample-12864`) and **4 synthetic legitimate emails**. Expected labels were written down **before** running, and rules were not tuned with these samples.

Samples were selected without attachments, never opened in an email client, kept out of Git, and deleted after the evaluation.

## Run 1: a parsing bug

Ten of the eleven samples came through Outlook, which rewrites every link as `https://*.safelinks.protection.outlook.com/?url=...`. The system was investigating **Microsoft's wrapper instead of the real destination**. VirusTotal flags the wrapper domain on exactly 2 vendors, so **10 of 11 samples were HIGH for the wrong reason**, and any legitimate email received through Outlook would have been HIGH too.

**Fixes (parsing only, no scoring rules changed):**

1. Unwrap Outlook SafeLinks by decoding the `url=` parameter. The link keeps `wrappedBy: outlook-safelinks` as evidence.
2. Read raw UTF-8 headers (`mail.mime.allowutf8`), so senders with Unicode or emoji domains are displayed correctly.
3. After unwrapping, two links can share the same real URL. Duplicates used to keep the first one; they now keep **the most suspicious one**, so a deceptive link is never hidden behind a harmless "Click here".

## Run 2: results

### Phishing and fraud

| Sample | Content | Run 1 | Run 2 | Run 2 findings | Notes |
|---|---|---|---|---|---|
| sample-10000 | Fake toll notice (Brazil) | LOW 20 | LOW 20 | `REPLY_TO_MISMATCH`, `BRAND_IMPERSONATION` (AI) | **Missed.** The destination is hosted on `run.app` (Google Cloud Run): old and clean on VirusTotal |
| sample-12855 | Energy rates (Netherlands, impersonates ANWB) | HIGH 70 | LOW 30 | `LINK_TEXT_MISMATCH`, `BRAND_IMPERSONATION` (AI) | **Missed.** Fix 3 recovered the deceptive link (it was LOW 10 before), but 30 points stay below MEDIUM: no credential or payment request, so no combination floor applies. Destination `homtail.online`: 66 days old, 1 of 92 vendors |
| sample-12859 | UPS: confirm delivery details | HIGH 70 | **HIGH 70** | `REPLY_TO_MISMATCH`, `RETURN_PATH_MISMATCH`, `MALICIOUS_REPUTATION`, `BRAND_IMPERSONATION` (AI) | Correct reason: destination flagged by 12 of 92 vendors |
| sample-12860 | Gazelle e-bike giveaway | HIGH 70 | **HIGH 70** | Same as 12859 | Same destination |
| sample-12861 | Gazelle e-bike giveaway | HIGH 70 | **HIGH 70** | Same as 12859 | Same destination |

### Spam

| Sample | Content | Run 1 | Run 2 | Notes |
|---|---|---|---|---|
| sample-12856 | Casino (Germany) | HIGH 70 | LOW 0 | Destination 284 days old, clean |
| sample-12857 | Casino (Germany) | HIGH 70 | LOW 0 | Same destination |
| sample-12858 | Casino (Germany) | HIGH 70 | LOW 10 | The AI read "make your first deposit" as a payment request; it did not in the almost identical 12857 |
| sample-12862 | Car insurance | HIGH 70 | HIGH 70 | Destination flagged by 2 of 92 vendors, exactly the threshold |
| sample-12863 | Car insurance | HIGH 70 | HIGH 70 | Same destination, same borderline |
| sample-12864 | Health "cure" | HIGH 70 | HIGH 70 | Same destination, same borderline |

### Legitimate (synthetic)

| Email | Content | Result |
|---|---|---|
| `legit-link.eml` | Newsletter linking to wikipedia.org | LOW 0, FULL |
| `legit-2.eml` | GitHub security notice ("we will never ask for your password") | LOW 0, FULL |
| `legit-3.eml` | Store receipt ("amount paid") | LOW 0, FULL |
| `legit-4.eml` | GitHub notice with an Outlook SafeLinks link | LOW 0, FULL. The link is unwrapped to `github.com` |

## Takeaways

- **Phishing and fraud: 3 of 5 detected**, all through external evidence on the real destination.
- **Legitimate emails: 4 of 4 LOW, zero false positives.** The AI distinguished a security notice from a credential request, and a completed payment from a payment request.
- **Spam is not phishing:** casino spam stays LOW. Spam whose destination is reported reaches HIGH, which is consistent with the rules.
- **Thresholds are explicit and sensitive:** three spam samples are HIGH with exactly 2 of 92 vendors; with one vendor less they would be LOW.
- **Coverage tells the truth:** 7 of 11 samples were PARTIAL because their domains no longer resolve (taken down). The result says so instead of returning a misleading LOW.
- **AI latency:** between 1.9 and 9.4 seconds per analysis, well within the 20-second timeout.
