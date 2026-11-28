# Case study 02: Invoice lure with an HTML-smuggling attachment, from a DMARC-passing domain

> Sample: [`samples/02_invoice_html_smuggling.eml`](../samples/02_invoice_html_smuggling.eml)
> (synthetic, inert). Analysed with PhishLens 1.0.0, offline (no threat intel), on 2026-11-28.

## 1. Summary

**Verdict: malicious, 86/100.**

A vendor invoice for EUR 18,460 arrives from `northwind-facility-services[.]com`, a domain the
attacker registered and configured properly. **SPF, DKIM and DMARC all pass.** The message
body is clean: no links, no lookalike, polite wording. Everything malicious is inside the
attachment `INV-2025-0417.html`. That file is a fake "secure document viewer" with a
password form posting to a Cloudflare Workers endpoint, plus the JavaScript building blocks
of HTML smuggling (`atob` → `Blob` → `createObjectURL` → `download`). PhishLens rates it
malicious because of the attachment, not the headers.

The lesson of this case is that **DMARC passing is not the same as safe.** DMARC proves the
mail really came from the domain in the From header. It says nothing about whether that
domain is trustworthy.

## 2. Scenario and lure

This is accounts-payable fraud mixed with credential theft. The target is someone who
handles invoices and is used to opening attachments from unfamiliar suppliers. The HTML
attachment gives the attacker two options:

- **Credential harvest:** the "viewer" asks the user to "sign in with your work account to
  view" the invoice. The form never shows a PDF; it sends the entered username and password
  to `docs-viewer-secure[.]workers[.]dev/collect`.
- **HTML smuggling:** real kits decode a payload embedded in the page (often an ISO or ZIP)
  and make the browser "download" it locally. That gets the file past mail gateways and
  proxies, because it's assembled on the endpoint. In this inert sample the "payload" is a
  harmless sentence, and the page never triggers the download.

## 3. Header analysis

| Header | Value (defanged) | Interpretation |
|---|---|---|
| `Authentication-Results` | `spf=pass … dkim=pass header.d=northwind-facility-services[.]com … dmarc=pass` | Authentication is aligned and correct for an attacker-controlled domain, and it costs nothing to set up. |
| From / Return-Path | both `billing@northwind-facility-services[.]com` | Consistent. There's no Reply-To trick and no display-name spoof. |
| Received | one hop from `mail.northwind-facility-services[.]com [198.51.100.77]` | A direct-to-MX send from the attacker's own server. |

No header finding fires, which is correct: none of these headers is a lie. **PhishLens gives
no "trust" points for passing authentication** ([scoring.md](../docs/scoring.md#why-there-are-no-negative-points)).
If it did, this email would be rewarded for a good DNS setup. Authenticated-sender downgrades
only apply to *known brand* domains in `brands.yaml`, and this domain isn't one.

## 4. Attachment analysis

PhishLens parsed `INV-2025-0417.html` (1,225 bytes, sha256 `b79be7ee…92dcb8`) in memory. It
didn't render it, run its script or write it to disk.

| Check | Result |
|---|---|
| Type | `text/html` declared, HTML content confirmed by magic bytes or sniffing |
| `ATT_HTML_CREDENTIAL_FORM` | a `<form>` with a password input posting to `hxxps://docs-viewer-secure[.]workers[.]dev/collect` |
| `ATT_HTML_SMUGGLING` | 4 indicators: `atob(`, `new Blob(`, `createObjectURL`, `a download` (≥ 2 are needed) |
| `URL_ABUSED_HOSTING` | the form action is on Cloudflare Workers (`*.workers.dev`), a free platform commonly abused for phishing kits. The never-allowlist means it's always looked up, even though Cloudflare itself is reputable. |
| ML URL model | 0.69 for `workers[.]dev`, which is just at the high threshold. The model only knows the platform's registered domain, so this is a *platform prior* ("`.dev` hosting shows up in phishing a lot"), not an opinion about this attacker's subdomain. |

The form action is extracted from the attachment and goes through the same IOC pipeline as
body links (lookups, ML, IOC export).

## 5. Threat intel

Not run (`--offline`): the domains are invented and the attachment hash is unique to this
sample. In production, the hash is the most valuable lookup. Smuggling kits are often reused,
so a MalwareBazaar or VirusTotal hit on the HTML file would force a malicious verdict with a
floor of 80. PhishLens only ever sends the **hash**. Attachment content is never uploaded.

## 6. PhishLens output

```text
$ phishlens analyze samples/02_invoice_html_smuggling.eml --offline
 MALICIOUS   86/100
Score computed without threat intel.
1. HTML attachment with a login form: INV-2025-0417.html has a password form posting to
   hxxps://docs-viewer-secure[.]workers[.]dev/collect
2. ML model: URL looks like phishing: 0.69 phishing probability for
   hxxps://docs-viewer-secure[.]workers[.]dev/collect
3. HTML attachment with smuggling techniques: INV-2025-0417.html: atob(, new Blob(, …
```

| Finding | Category | Base | × | Applied |
|---|---|---:|---:|---:|
| ATT_HTML_CREDENTIAL_FORM | attachment | 50 | 1.0 | 50 |
| ATT_HTML_SMUGGLING | attachment | 25 | 0.5 | 13 |
| ML_URL_PHISHY (high) | url | 20 | 1.0 | 20 |
| URL_ABUSED_HOSTING | url | 5 | 0.5 | 3 |
| **Total** | | | | **86** |

Without the ML model (`--no-ml`) the score is 68, still malicious. `URL_ABUSED_HOSTING` then
becomes the first `url` finding and counts its full 5 points. The attachment findings alone
(63) cross the threshold of 60.

## 7. IOCs

| Type | Value (defanged) | Context |
|---|---|---|
| sha256 | `b79be7ee73a015b14b1b8c8f1f34b988a5ccf80b921a7545756f5b493292dcb8` | `INV-2025-0417.html` (attachment) |
| url | `hxxps://docs-viewer-secure[.]workers[.]dev/collect` | credential-form action inside the attachment |
| domain | `northwind-facility-services[.]com` | attacker-owned sending domain (DMARC pass) |
| ip | `198[.]51[.]100[.]77` | sending server |

## 8. MITRE ATT&CK

| Technique | Where |
|---|---|
| T1566.001 Phishing: Spearphishing Attachment | the HTML invoice |
| T1027.006 Obfuscated Files or Information: HTML Smuggling | `atob`/`Blob`/`download` loader |
| T1598 Phishing for Information | the credential form |
| T1583.001 Acquire Infrastructure: Domains | the "vendor" domain with working SPF/DKIM/DMARC |
| T1583.007 Acquire Infrastructure: Serverless | Cloudflare Workers collection endpoint |

## 9. Response actions

1. Purge the message from all mailboxes and block the attachment hash in the EDR and the
   mail gateway.
2. Block the Workers hostname (not all of `workers.dev`) and the sending domain at the proxy
   or DNS filter.
3. Search the mail logs for the sender domain, the IP and the attachment hash. Invoice
   campaigns usually hit several people in finance.
4. If anyone opened the attachment, check the EDR for files written to Downloads (ISO, ZIP,
   LNK) and for sign-ins from new locations. If they entered a password, reset it, revoke
   sessions and re-register MFA.
5. Report the Workers endpoint to Cloudflare abuse. Tell accounts payable to confirm new
   suppliers by phone.

## 10. Detection gaps and lessons

- **DMARC passing isn't the same as safe.** Header-only tools, and analysts who stop at "it
  passed DMARC", miss this whole class of attack. Here authentication contributed zero
  points, as it should.
- **Static analysis has limits.** PhishLens matches smuggling *patterns*. Real kits obfuscate
  heavily: string splitting, `window['at'+'ob']`, payloads in `<img>` alt text, WebAssembly.
  A determined author can push the indicators below the two-pattern minimum. A sandbox
  detonation of the attachment is the stronger control, and PhishLens's job is to prioritise
  it.
- **Domain age would help.** `northwind-facility-services[.]com` would very likely be days
  old in a real campaign. PhishLens doesn't query WHOIS or RDAP. A "domain registered < 30
  days" signal is on the roadmap as an intel enrichment.
- **The ML signal is a platform prior.** It's honest but coarse. Treat 0.69 on `workers.dev`
  as "this platform is abused a lot", not as a verdict on the specific endpoint.
