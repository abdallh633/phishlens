# PhishLens report

## 🔴 MALICIOUS — 78/100

_Score computed without threat intel._

<details><summary>Score breakdown</summary>

| Finding | Category | Base | × | Points | Instances |
|---|---|---|---|---|---|
| AUTH\_DMARC\_FAIL | auth | 25 | 1.0 | 25 | 1 |
| HDR\_DISPLAYNAME\_SPOOF | header | 25 | 1.0 | 25 | 1 |
| URL\_QR\_CODE | url | 15 | 1.0 | 15 | 1 |
| AUTH\_SPF\_SOFTFAIL | auth | 10 | 0.5 | 5 | 1 |
| CNT\_URGENCY | content | 5 | 1.0 | 5 | 1 |
| URL\_ABUSED\_HOSTING | url | 5 | 0.5 | 3 | 1 |

Raw total 78 → score 78 (cap 100).

</details>

### Top reasons

1. DMARC failed: dmarc=fail for header.from secure-identity-alerts\[.\]example\[.\]net
2. Display name impersonates another sender: display name "Microsoft Authenticator" but From domain is example\[.\]net \(not a microsoft domain\)
3. URL hidden in a QR code: QR code → hxxps://mfa-reenroll-example\[.\]pages\[.\]dev/m365/enroll?u=victim%40example.com \(From example\[.\]net\)

### Summary

| Field | Value |
|---|---|
| Subject | Urgent: MFA re-enrollment required for victim@example\[.\]com |
| From | "Microsoft Authenticator" &lt;notify@secure-identity-alerts\[.\]example\[.\]net&gt; |
| Reply-To | — |
| Return-Path | notify@secure-identity-alerts\[.\]example\[.\]net |
| To | victim@example\[.\]com |
| Date | 2025-11-10T07:58:40\+00:00 |
| Message-ID | &lt;mfa.reenroll.55c1@secure-identity-alerts\[.\]example\[.\]net&gt; |
| Counts | 1 hops · 1 URLs · 1 attachments |

### Authentication

| Check | Result | Domain |
|---|---|---|
| SPF | softfail | secure-identity-alerts\[.\]example\[.\]net |
| DKIM | none | — |
| DMARC | fail | secure-identity-alerts\[.\]example\[.\]net |

### Findings

| Severity | ID | Title | Evidence (defanged) | ATT&CK | Points |
|---|---|---|---|---|---|
| HIGH | AUTH\_DMARC\_FAIL | DMARC failed | dmarc=fail for header.from secure-identity-alerts\[.\]example\[.\]net | T1566 | 25 |
| HIGH | HDR\_DISPLAYNAME\_SPOOF | Display name impersonates another sender | display name "Microsoft Authenticator" but From domain is example\[.\]net \(not a microsoft domain\) | T1566 | 25 |
| MEDIUM | AUTH\_SPF\_SOFTFAIL | SPF soft-failed | spf=softfail for smtp.mailfrom secure-identity-alerts\[.\]example\[.\]net | T1566 | 5 \(10 × 0.5\) |
| MEDIUM | URL\_QR\_CODE | URL hidden in a QR code | QR code → hxxps://mfa-reenroll-example\[.\]pages\[.\]dev/m365/enroll?u=victim%40example.com \(From example\[.\]net\) | T1566.002 | 15 |
| LOW | CNT\_URGENCY | Urgent or threatening language | urgency phrases: "urgent", "within 24 hours", "expires today" | — | 5 |
| LOW | URL\_ABUSED\_HOSTING | Link to a commonly abused hosting service | hxxps://mfa-reenroll-example\[.\]pages\[.\]dev/m365/enroll?u=victim%40example.com is hosted on Cloudflare Pages | T1566.002 | 3 \(5 × 0.5\) |

### Threat intel

_No threat-intel lookups._

### ML URL model

_Model url-hgb\_domain-20261126 · thresholds high 0.69 / medium 0.51 · one score per domain · lexical features only, URLs never visited_

| URL (defanged) | Phishing probability | Band |
|---|---|---|
| hxxps://mfa-reenroll-example\[.\]pages\[.\]dev/m365/enroll?u=victim%40example.com | 0.50 █████ | low |

### URLs

| URL (defanged, never visited) | Registered domain | Source | Link text |
|---|---|---|---|
| hxxps://mfa-reenroll-example\[.\]pages\[.\]dev/m365/enroll?u=victim%40example.com | pages\[.\]dev | qr\_code | — |

### Attachments

| Name | Declared | Detected | Size | SHA-256 | Flags |
|---|---|---|---|---|---|
| enroll.png | image/png | image/png | 7,940 | dbee105eff49dd947b72313059344a0c9a08b7818ce4487bf71dcd90bc7668aa | — |

### Received hops

| # | From | By | IP | Timestamp | Delay |
|---|---|---|---|---|---|
| 1 | smtp\[.\]secure-identity-alerts\[.\]example\[.\]net | mx1\[.\]example\[.\]com | 192.0.2\[.\]141 | 2025-11-10T07:58:44\+00:00 | — |

### IOCs

| IOC (defanged) | Type | Origin | Related findings | Intel |
|---|---|---|---|---|
| enroll.png \(sha256 dbee105e…68aa\) | sha256 | attachment | — | not\_checked |
| hxxps://mfa-reenroll-example\[.\]pages\[.\]dev/m365/enroll?u=victim%40example.com | url | qr\_code | URL\_ABUSED\_HOSTING, URL\_QR\_CODE | not\_checked |
| example\[.\]net | domain | from | HDR\_DISPLAYNAME\_SPOOF, URL\_QR\_CODE | not\_checked |

### Recommended actions

1. Quarantine the message tenant-wide \(all recipients\) and keep the original as evidence.
2. Block the listed URLs and domains at the web proxy / DNS filter, and search mail logs for other recipients of this sender or these links.
3. Report the impersonating domain to the brand's abuse contact \(and its registrar\) and consider a takedown request.
4. Warn the recipients; if a user reported this message, thank them and share the outcome.

### Metadata

| Field | Value |
|---|---|
| Analyzed at | 2026-01-01T00:00:00\+00:00 |
| Source file | 03\_quishing\_mfa.eml |
| PhishLens version | 1.0.0 |
| Report schema | 1.2 |
