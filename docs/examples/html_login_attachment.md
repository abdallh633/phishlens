# PhishLens report

## 🔴 MALICIOUS — 60/100

_Score computed without threat intel._

<details><summary>Score breakdown</summary>

| Finding | Category | Base | × | Points | Instances |
|---|---|---|---|---|---|
| ATT\_HTML\_CREDENTIAL\_FORM | attachment | 50 | 1.0 | 50 | 1 |
| AUTH\_MISSING | auth | 10 | 1.0 | 10 | 1 |

Raw total 60 → score 60 (cap 100).

</details>

### Top reasons

1. HTML attachment with a login form: secure-message.html has a password form posting to hxxps://collect\[.\]example\[.\]net/p
2. No authentication results: no SPF, DKIM or DMARC result in the headers

### Summary

| Field | Value |
|---|---|
| Subject | You have a secure message |
| From | "Accounts" &lt;accounts@billing\[.\]example\[.\]net&gt; |
| Reply-To | — |
| Return-Path | — |
| To | victim@example\[.\]com |
| Date | 2024-11-13T09:30:00\+00:00 |
| Message-ID | &lt;secure-message.html@billing\[.\]example\[.\]net&gt; |
| Counts | 0 hops · 0 URLs · 1 attachments |

### Authentication

| Check | Result | Domain |
|---|---|---|
| SPF | missing | — |
| DKIM | missing | — |
| DMARC | missing | — |

### Findings

| Severity | ID | Title | Evidence (defanged) | ATT&CK | Points |
|---|---|---|---|---|---|
| HIGH | ATT\_HTML\_CREDENTIAL\_FORM | HTML attachment with a login form | secure-message.html has a password form posting to hxxps://collect\[.\]example\[.\]net/p | T1566.001 | 50 |
| MEDIUM | AUTH\_MISSING | No authentication results | no SPF, DKIM or DMARC result in the headers | — | 10 |

### Threat intel

_No threat-intel lookups._

### ML URL model

_Model url-hgb\_domain-20261126 · thresholds high 0.69 / medium 0.51 · one score per domain · lexical features only, URLs never visited_

| URL (defanged) | Phishing probability | Band |
|---|---|---|
| hxxps://collect\[.\]example\[.\]net/p | 0.44 ████ | low |

### URLs

_No URLs._

### Attachments

| Name | Declared | Detected | Size | SHA-256 | Flags |
|---|---|---|---|---|---|
| secure-message.html | text/html | text/html | 356 | f208d31d07f930699fc2db11e94cb000258880a10340e4c7ad59062d3adb8610 | html\_file, html\_credential\_form |

### Received hops

_No Received headers._

### IOCs

| IOC (defanged) | Type | Origin | Related findings | Intel |
|---|---|---|---|---|
| secure-message.html \(sha256 f208d31d…8610\) | sha256 | attachment | ATT\_HTML\_CREDENTIAL\_FORM | not\_checked |
| hxxps://collect\[.\]example\[.\]net/p | url | form\_action | ATT\_HTML\_CREDENTIAL\_FORM | not\_checked |
| example\[.\]net | domain | form\_action | — | not\_checked |

### Recommended actions

1. Quarantine the message tenant-wide \(all recipients\) and keep the original as evidence.
2. Block the listed URLs and domains at the web proxy / DNS filter, and search mail logs for other recipients of this sender or these links.
3. If anyone clicked or submitted credentials, reset their password, revoke active sessions and re-register their MFA methods.
4. Block the attachment hashes in the EDR, purge the message from all mailboxes, and open the attachment only inside a sandbox.
5. Warn the recipients; if a user reported this message, thank them and share the outcome.

### Metadata

| Field | Value |
|---|---|
| Analyzed at | 2026-01-01T00:00:00\+00:00 |
| Source file | html\_login\_attachment.eml |
| PhishLens version | 1.0.0 |
| Report schema | 1.2 |
