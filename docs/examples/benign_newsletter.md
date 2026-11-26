# PhishLens report

## 🟢 CLEAN — 5/100

_Score computed without threat intel._

<details><summary>Score breakdown</summary>

| Finding | Category | Base | × | Points | Instances |
|---|---|---|---|---|---|
| HDR\_RETURNPATH\_MISMATCH | header | 5 | 1.0 | 5 | 1 |

Raw total 5 → score 5 (cap 100).

</details>

### Top reasons

1. Return-Path differs from From: Return-Path bounces\+4471-ab12-victim=example.com@sendgrid\[.\]net vs From contoso-outdoors\[.\]com

### Summary

| Field | Value |
|---|---|
| Subject | Winter gear is here - up to 40% off jackets |
| From | "Contoso Outdoors" &lt;news@contoso-outdoors\[.\]com&gt; |
| Reply-To | — |
| Return-Path | bounces\+4471-ab12-victim=example.com@sendgrid\[.\]net |
| To | victim@example\[.\]com |
| Date | 2024-11-12T15:00:00\+00:00 |
| Message-ID | &lt;winter-2024.4471@contoso-outdoors\[.\]com&gt; |
| Counts | 2 hops · 10 URLs · 0 attachments |

### Authentication

| Check | Result | Domain |
|---|---|---|
| SPF | pass | sendgrid\[.\]net |
| DKIM | pass | contoso-outdoors\[.\]com |
| DMARC | pass | contoso-outdoors\[.\]com |

### Findings

| Severity | ID | Title | Evidence (defanged) | ATT&CK | Points |
|---|---|---|---|---|---|
| LOW | HDR\_RETURNPATH\_MISMATCH | Return-Path differs from From | Return-Path bounces\+4471-ab12-victim=example.com@sendgrid\[.\]net vs From contoso-outdoors\[.\]com | — | 5 |

### Threat intel

_No threat-intel lookups._

### ML URL model

_Model url-hgb\_domain-20261126 · thresholds high 0.69 / medium 0.51 · lexical features only, URLs never visited_

| URL (defanged) | Phishing probability | Band |
|---|---|---|
| hxxps://u4471\[.\]ct\[.\]sendgrid\[.\]net/ls/click?upn=aGVsbG8td2ludGVy | 0.51 █████ | low |
| hxxps://www\[.\]contoso-outdoors\[.\]com/stores | 0.50 █████ | low |
| hxxps://u4471\[.\]ct\[.\]sendgrid\[.\]net/asm/unsubscribe/?user\_id=4471 | 0.51 █████ | low |
| hxxps://u4471\[.\]ct\[.\]sendgrid\[.\]net/ls/click?upn=dmlldy1icm93c2Vy | 0.51 █████ | low |
| hxxps://www\[.\]contoso-outdoors\[.\]com | 0.50 █████ | low |

### URLs

| URL (defanged, never visited) | Registered domain | Source | Link text |
|---|---|---|---|
| hxxps://u4471\[.\]ct\[.\]sendgrid\[.\]net/ls/click?upn=aGVsbG8td2ludGVy | sendgrid\[.\]net | text\_body | — |
| hxxps://www\[.\]contoso-outdoors\[.\]com/stores | contoso-outdoors\[.\]com | text\_body | — |
| hxxps://u4471\[.\]ct\[.\]sendgrid\[.\]net/asm/unsubscribe/?user\_id=4471 | sendgrid\[.\]net | text\_body | — |
| hxxps://u4471\[.\]ct\[.\]sendgrid\[.\]net/ls/click?upn=dmlldy1icm93c2Vy | sendgrid\[.\]net | html\_href | View in browser |
| hxxps://u4471\[.\]ct\[.\]sendgrid\[.\]net/ls/click?upn=aGVsbG8td2ludGVy | sendgrid\[.\]net | html\_href | Shop the sale |
| hxxps://www\[.\]contoso-outdoors\[.\]com/stores | contoso-outdoors\[.\]com | html\_href | Find a store |
| hxxps://www\[.\]contoso-outdoors\[.\]com | contoso-outdoors\[.\]com | html\_href | contoso-outdoors\[.\]com |
| hxxps://u4471\[.\]ct\[.\]sendgrid\[.\]net/asm/unsubscribe/?user\_id=4471 | sendgrid\[.\]net | html\_href | Unsubscribe |
| hxxps://u4471\[.\]ct\[.\]sendgrid\[.\]net/wf/open?upn=b3Blbi10cmFjaw | sendgrid\[.\]net | html\_img | — |
| hxxps://cdn\[.\]contoso-outdoors\[.\]com/img/jackets.jpg | contoso-outdoors\[.\]com | html\_img | — |

### Attachments

_No attachments._

### Received hops

| # | From | By | IP | Timestamp | Delay |
|---|---|---|---|---|---|
| 1 | o1\[.\]ptr4471\[.\]sendgrid\[.\]net | mx\[.\]example\[.\]net | 198.51.100\[.\]77 | 2024-11-12T15:00:02\+00:00 | — |
| 2 | mx\[.\]example\[.\]net | mailstore\[.\]example\[.\]net | — | 2024-11-12T15:00:04\+00:00 | \+2s |

### IOCs

| IOC (defanged) | Type | Origin | Related findings | Intel |
|---|---|---|---|---|
| hxxps://u4471\[.\]ct\[.\]sendgrid\[.\]net/ls/click?upn=aGVsbG8td2ludGVy | url | text\_body | — | not\_checked |
| hxxps://www\[.\]contoso-outdoors\[.\]com/stores | url | text\_body | — | not\_checked |
| hxxps://u4471\[.\]ct\[.\]sendgrid\[.\]net/asm/unsubscribe/?user\_id=4471 | url | text\_body | — | not\_checked |
| hxxps://u4471\[.\]ct\[.\]sendgrid\[.\]net/ls/click?upn=dmlldy1icm93c2Vy | url | html\_href | — | not\_checked |
| hxxps://www\[.\]contoso-outdoors\[.\]com | url | html\_href | — | not\_checked |
| contoso-outdoors\[.\]com | domain | from | HDR\_RETURNPATH\_MISMATCH | not\_checked |
| sendgrid\[.\]net | domain | return\_path | HDR\_RETURNPATH\_MISMATCH | not\_checked |

### Recommended actions

1. Re-run with threat intel enabled \(API keys configured, without --offline\) before closing: this verdict was computed without threat intel.
2. No action needed; close the ticket if the user report has no other context.

### Metadata

| Field | Value |
|---|---|
| Analyzed at | 2026-01-01T00:00:00\+00:00 |
| Source file | benign\_newsletter.eml |
| PhishLens version | 0.5.0 |
| Report schema | 1.1 |
