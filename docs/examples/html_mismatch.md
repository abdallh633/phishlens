# PhishLens report

## 🔴 MALICIOUS — 100/100

_Score computed without threat intel._

<details><summary>Score breakdown</summary>

| Finding | Category | Base | × | Points | Instances |
|---|---|---|---|---|---|
| AUTH\_DMARC\_FAIL | auth | 25 | 1.0 | 25 | 1 |
| HDR\_DISPLAYNAME\_SPOOF | header | 25 | 1.0 | 25 | 1 |
| URL\_LOOKALIKE | url | 25 | 1.0 | 25 | 2 |
| ML\_URL\_PHISHY | url | 20 | 0.5 | 10 | 1 |
| CNT\_CREDENTIAL\_REQUEST | content | 10 | 1.0 | 10 | 1 |
| HDR\_REPLYTO\_MISMATCH | header | 15 | 0.5 | 8 | 1 |
| URL\_TEXT\_MISMATCH | url | 20 | 0.25 | 5 | 1 |
| AUTH\_SPF\_SOFTFAIL | auth | 10 | 0.5 | 5 | 1 |
| CNT\_URGENCY | content | 5 | 0.5 | 3 | 1 |

Raw total 116 → score 100 (cap 100).

</details>

### Top reasons

1. DMARC failed: dmarc=fail for header.from paypa1-account\[.\]com
2. Display name impersonates another sender: display name "PayPal" but From domain is paypa1-account\[.\]com \(not a paypal domain\)
3. Domain imitates a known brand: From domain paypa1-account\[.\]com resembles paypal\[.\]com \(identical after homoglyph normalization; raw edit distance 1\)

### Summary

| Field | Value |
|---|---|
| Subject | Action required: your account is limited |
| From | "PayPal" &lt;service@paypa1-account\[.\]com&gt; |
| Reply-To | help@paypal-resolution-center\[.\]com |
| Return-Path | service@paypa1-account\[.\]com |
| To | victim@example\[.\]com |
| Date | 2024-11-06T14:22:10\+00:00 |
| Message-ID | &lt;a1b2c3@paypa1-account\[.\]com&gt; |
| Counts | 1 hops · 2 URLs · 0 attachments |

### Authentication

| Check | Result | Domain |
|---|---|---|
| SPF | softfail | paypa1-account\[.\]com |
| DKIM | none | — |
| DMARC | fail | paypa1-account\[.\]com |

### Findings

| Severity | ID | Title | Evidence (defanged) | ATT&CK | Points |
|---|---|---|---|---|---|
| HIGH | AUTH\_DMARC\_FAIL | DMARC failed | dmarc=fail for header.from paypa1-account\[.\]com | T1566 | 25 |
| HIGH | HDR\_DISPLAYNAME\_SPOOF | Display name impersonates another sender | display name "PayPal" but From domain is paypa1-account\[.\]com \(not a paypal domain\) | T1566 | 25 |
| HIGH | ML\_URL\_PHISHY | ML model: URL looks like phishing | ML model: 0.98 phishing probability for hxxps://secure-login\[.\]paypa1-account\[.\]com/verify?id=8842&amp;s=1 \(domain paypa1-account\[.\]com, threshold 0.69\) | T1566.002 | 10 \(20 × 0.5\) |
| HIGH | URL\_LOOKALIKE | Domain imitates a known brand | From domain paypa1-account\[.\]com resembles paypal\[.\]com \(identical after homoglyph normalization; raw edit distance 1\) | T1566.002 | 25 |
| HIGH | URL\_LOOKALIKE | Domain imitates a known brand | Reply-To domain paypal-resolution-center\[.\]com contains the brand name "paypal" \(legitimate: paypal\[.\]com\) | T1566.002 | \+0 · counted once |
| HIGH | URL\_TEXT\_MISMATCH | Link text shows a different domain than its target | link text "hxxps://paypal\[.\]com" → actually goes to secure-login\[.\]paypa1-account\[.\]com | T1566.002 | 5 \(20 × 0.25\) |
| MEDIUM | AUTH\_SPF\_SOFTFAIL | SPF soft-failed | spf=softfail for smtp.mailfrom paypa1-account\[.\]com | T1566 | 5 \(10 × 0.5\) |
| MEDIUM | CNT\_CREDENTIAL\_REQUEST | Asks for credentials or account verification | credential phrases: "confirm your identity" | — | 10 |
| MEDIUM | HDR\_REPLYTO\_MISMATCH | Reply-To differs from From | Reply-To help@paypal-resolution-center\[.\]com vs From paypa1-account\[.\]com | T1566 | 8 \(15 × 0.5\) |
| LOW | CNT\_URGENCY | Urgent or threatening language | urgency phrases: "action required", "account is limited", "unusual activity" | — | 3 \(5 × 0.5\) |

### Threat intel

_No threat-intel lookups._

### ML URL model

_Model url-hgb\_domain-20261126 · thresholds high 0.69 / medium 0.51 · one score per domain · lexical features only, URLs never visited_

| URL (defanged) | Phishing probability | Band |
|---|---|---|
| hxxps://secure-login\[.\]paypa1-account\[.\]com/verify?id=8842&amp;s=1 | 0.98 █████████ | high |
| hxxps://www\[.\]paypal\[.\]com/help | 0.46 ████ | low |

### URLs

| URL (defanged, never visited) | Registered domain | Source | Link text |
|---|---|---|---|
| hxxps://secure-login\[.\]paypa1-account\[.\]com/verify?id=8842&amp;s=1 | paypa1-account\[.\]com | html\_href | hxxps://paypal\[.\]com |
| hxxps://www\[.\]paypal\[.\]com/help | paypal\[.\]com | html\_href | Help Center |

### Attachments

_No attachments._

### Received hops

| # | From | By | IP | Timestamp | Delay |
|---|---|---|---|---|---|
| 1 | smtp\[.\]paypa1-account\[.\]com | mx\[.\]example\[.\]net | 198.51.100\[.\]66 | 2024-11-06T14:22:12\+00:00 | — |

### IOCs

| IOC (defanged) | Type | Origin | Related findings | Intel |
|---|---|---|---|---|
| hxxps://secure-login\[.\]paypa1-account\[.\]com/verify?id=8842&amp;s=1 | url | html\_href | ML\_URL\_PHISHY, URL\_TEXT\_MISMATCH | not\_checked |
| hxxps://www\[.\]paypal\[.\]com/help | url | html\_href | — | not\_checked |
| paypa1-account\[.\]com | domain | from | AUTH\_DMARC\_FAIL, AUTH\_SPF\_SOFTFAIL, HDR\_DISPLAYNAME\_SPOOF, HDR\_REPLYTO\_MISMATCH, ML\_URL\_PHISHY, URL\_LOOKALIKE | not\_checked |
| paypal-resolution-center\[.\]com | domain | reply\_to | HDR\_REPLYTO\_MISMATCH, URL\_LOOKALIKE | not\_checked |

### Recommended actions

1. Quarantine the message tenant-wide \(all recipients\) and keep the original as evidence.
2. Block the listed URLs and domains at the web proxy / DNS filter, and search mail logs for other recipients of this sender or these links.
3. If anyone clicked or submitted credentials, reset their password, revoke active sessions and re-register their MFA methods.
4. Report the impersonating domain to the brand's abuse contact \(and its registrar\) and consider a takedown request.
5. Warn the recipients; if a user reported this message, thank them and share the outcome.

### Metadata

| Field | Value |
|---|---|
| Analyzed at | 2026-01-01T00:00:00\+00:00 |
| Source file | html\_mismatch.eml |
| PhishLens version | 0.5.0 |
| Report schema | 1.2 |
