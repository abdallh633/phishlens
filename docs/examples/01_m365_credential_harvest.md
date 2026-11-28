# PhishLens report

## 🔴 MALICIOUS — 100/100

_Score computed without threat intel._

<details><summary>Score breakdown</summary>

| Finding | Category | Base | × | Points | Instances |
|---|---|---|---|---|---|
| AUTH\_DMARC\_FAIL | auth | 25 | 1.0 | 25 | 1 |
| HDR\_DISPLAYNAME\_SPOOF | header | 25 | 1.0 | 25 | 1 |
| URL\_LOOKALIKE | url | 25 | 1.0 | 25 | 2 |
| AUTH\_SPF\_FAIL | auth | 20 | 0.5 | 10 | 1 |
| URL\_TEXT\_MISMATCH | url | 20 | 0.5 | 10 | 1 |
| CNT\_CREDENTIAL\_REQUEST | content | 10 | 1.0 | 10 | 1 |
| ML\_URL\_PHISHY | url | 10 | 0.25 | 3 | 1 |
| CNT\_URGENCY | content | 5 | 0.5 | 3 | 1 |
| HDR\_RETURNPATH\_MISMATCH | header | 5 | 0.5 | 3 | 1 |

Raw total 114 → score 100 (cap 100).

</details>

### Top reasons

1. DMARC failed: dmarc=fail for header.from micr0soft-365\[.\]com
2. Display name impersonates another sender: display name "Microsoft 365" but From domain is micr0soft-365\[.\]com \(not a microsoft domain\)
3. Domain imitates a known brand: From domain micr0soft-365\[.\]com resembles microsoft\[.\]com \(identical after homoglyph normalization; raw edit distance 1\)

### Summary

| Field | Value |
|---|---|
| Subject | Action required: your mailbox storage is full |
| From | "Microsoft 365" &lt;no-reply@micr0soft-365\[.\]com&gt; |
| Reply-To | — |
| Return-Path | bounce-7f3a9c@mx-relay\[.\]quota-notify\[.\]example\[.\]net |
| To | victim@example\[.\]com |
| Date | 2025-11-18T06:42:15\+00:00 |
| Message-ID | &lt;20251118064215.7f3a9c@micr0soft-365\[.\]com&gt; |
| Counts | 2 hops · 2 URLs · 0 attachments |

### Authentication

| Check | Result | Domain |
|---|---|---|
| SPF | fail | quota-notify\[.\]example\[.\]net |
| DKIM | none | — |
| DMARC | fail | micr0soft-365\[.\]com |

### Findings

| Severity | ID | Title | Evidence (defanged) | ATT&CK | Points |
|---|---|---|---|---|---|
| HIGH | AUTH\_DMARC\_FAIL | DMARC failed | dmarc=fail for header.from micr0soft-365\[.\]com | T1566 | 25 |
| HIGH | AUTH\_SPF\_FAIL | SPF failed | spf=fail for smtp.mailfrom quota-notify\[.\]example\[.\]net | T1566 | 10 \(20 × 0.5\) |
| HIGH | HDR\_DISPLAYNAME\_SPOOF | Display name impersonates another sender | display name "Microsoft 365" but From domain is micr0soft-365\[.\]com \(not a microsoft domain\) | T1566 | 25 |
| HIGH | URL\_LOOKALIKE | Domain imitates a known brand | From domain micr0soft-365\[.\]com resembles microsoft\[.\]com \(identical after homoglyph normalization; raw edit distance 1\) | T1566.002 | 25 |
| HIGH | URL\_LOOKALIKE | Domain imitates a known brand | mailbox-quota-micr0soft\[.\]com resembles microsoft\[.\]com \(identical after homoglyph normalization; raw edit distance 1\) | T1566.002 | \+0 · counted once |
| HIGH | URL\_TEXT\_MISMATCH | Link text shows a different domain than its target | link text "hxxps://outlook\[.\]office365\[.\]com/storage" → actually goes to outlook-office365\[.\]mailbox-quota-micr0soft\[.\]com | T1566.002 | 10 \(20 × 0.5\) |
| MEDIUM | CNT\_CREDENTIAL\_REQUEST | Asks for credentials or account verification | credential phrases: "verify your account" | — | 10 |
| MEDIUM | ML\_URL\_PHISHY | ML model: URL looks like phishing | ML model: 0.62 phishing probability for hxxps://outlook-office365\[.\]mailbox-quota-micr0soft\[.\]com/owa/storage/upgrade?tenant=example.com&amp;uid=7f3a9c \(domain mailbox-quota-micr0soft\[.\]com, threshold 0.51\) | T1566.002 | 3 \(10 × 0.25\) |
| LOW | CNT\_URGENCY | Urgent or threatening language | urgency phrases: "action required", "within 24 hours" | — | 3 \(5 × 0.5\) |
| LOW | HDR\_RETURNPATH\_MISMATCH | Return-Path differs from From | Return-Path bounce-7f3a9c@mx-relay\[.\]quota-notify\[.\]example\[.\]net vs From micr0soft-365\[.\]com | — | 3 \(5 × 0.5\) |

### Threat intel

_No threat-intel lookups._

### ML URL model

_Model url-hgb\_domain-20261126 · thresholds high 0.69 / medium 0.51 · one score per domain · lexical features only, URLs never visited_

| URL (defanged) | Phishing probability | Band |
|---|---|---|
| hxxps://outlook-office365\[.\]mailbox-quota-micr0soft\[.\]com/owa/storage/upgrade?tenant=example.com&amp;uid=7f3a9c | 0.62 ██████ | medium |

### URLs

| URL (defanged, never visited) | Registered domain | Source | Link text |
|---|---|---|---|
| hxxps://outlook-office365\[.\]mailbox-quota-micr0soft\[.\]com/owa/storage/upgrade?tenant=example.com&amp;uid=7f3a9c | mailbox-quota-micr0soft\[.\]com | text\_body | — |
| hxxps://outlook-office365\[.\]mailbox-quota-micr0soft\[.\]com/owa/storage/upgrade?tenant=example.com&amp;uid=7f3a9c | mailbox-quota-micr0soft\[.\]com | html\_href | hxxps://outlook\[.\]office365\[.\]com/storage |

### Attachments

_No attachments._

### Received hops

| # | From | By | IP | Timestamp | Delay |
|---|---|---|---|---|---|
| 1 | localhost | mx-relay\[.\]quota-notify\[.\]example\[.\]net | 198.51.100\[.\]23 | 2025-11-18T06:42:17\+00:00 | — |
| 2 | mx-relay\[.\]quota-notify\[.\]example\[.\]net | mx1\[.\]example\[.\]com | 203.0.113\[.\]45 | 2025-11-18T06:42:19\+00:00 | \+2s |

### IOCs

| IOC (defanged) | Type | Origin | Related findings | Intel |
|---|---|---|---|---|
| hxxps://outlook-office365\[.\]mailbox-quota-micr0soft\[.\]com/owa/storage/upgrade?tenant=example.com&amp;uid=7f3a9c | url | text\_body | ML\_URL\_PHISHY, URL\_TEXT\_MISMATCH | not\_checked |
| micr0soft-365\[.\]com | domain | from | AUTH\_DMARC\_FAIL, HDR\_DISPLAYNAME\_SPOOF, HDR\_RETURNPATH\_MISMATCH, URL\_LOOKALIKE | not\_checked |
| example\[.\]net | domain | return\_path | — | not\_checked |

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
| Source file | 01\_m365\_credential\_harvest.eml |
| PhishLens version | 1.0.0 |
| Report schema | 1.2 |
