# Case study 03: A real 2024 "password expiry" phish hosted on Cloudflare R2

> Sample: [`samples/real/nazario-2024-057.eml`](../samples/real/nazario-2024-057.eml): a **real**
> phishing email, sanitized. Source: José Nazario's phishing corpus, `phishing-2024.mbox`,
> message 57, received 2024-02-15. Licence: **CC BY 4.0**
> ([monkey.org/~jose/phishing](https://monkey.org/~jose/phishing/)). Analysed with PhishLens
> 1.0.0 offline and with **live VirusTotal on 2026-11-28**.

## 1. Summary

| Mode | Verdict | Score |
|---|---|---:|
| Offline (heuristics + ML) | suspicious | 56 |
| Live intel (VirusTotal, 2026-11-28) | **malicious** | **96** |

This is a short "your password is due for renewal" email that pretends to come from the
recipient's own IT department. The display name is `IT SUPPORT@<recipient's domain>`, but the
real sender is `account@femsco[.]cam`, a domain with valid SPF, DKIM and DMARC. The only link
goes to an HTML page in a public **Cloudflare R2** bucket (`pub-….r2[.]dev`), with the
victim's address in the URL fragment so the kit can pre-fill the login form. Offline,
PhishLens flags it as suspicious, from internal impersonation, the Reply-To trick, the ML
model and abused hosting. With threat intel it becomes malicious: **12/92 VirusTotal engines
flag the URL** and 4/92 flag the sending domain.

## 2. Provenance and sanitization

The corpus is real phishing sent to the corpus owner's mailbox. Before committing it, I made
these changes, all reproducibly with `scripts/sanitize_real_sample.py`:

- I replaced the recipient's address, name and domain everywhere (headers, body, the URL
  fragment) with `victim@example.org` / `example.org` / `victim`.
- I renamed the corpus owner's receiving server (`mx.example.org`) and removed its private
  headers: X-HE-*, X-Rspamd-*, X-FDA, X-Stat-Signature, the spam score, and its ARC seal and
  message signature.
- I **kept the attacker's infrastructure as found** (sending domain, sending IP, phishing
  URL) so the analysis and the intel lookups can be reproduced. In this write-up it only
  appears defanged. The DKIM signature no longer verifies after sanitization, so I relied on
  the receiving server's original `Authentication-Results`, as an analyst would.

The sanitization itself had one side effect. The Reply-To now points to `example.org`, so
PhishLens looked up `example[.]org` on VirusTotal (clean). In the original it was the
victim's own domain. The conclusion is the same: "replies go to *your* domain, while the
mail comes from somewhere else".

## 3. Scenario and lure

> *"jose Password Expiry Notice. Your Password is due for Renewal … Enter Same passvvord of
> identification To Continue."* (button: **Activate Same Password**)

This is a credential harvest dressed up as a routine IT notice. It has every hallmark of
mass-produced kit mail. The recipient's mailbox name is used as their first name. The footer
is "© 2024 \<victim domain\> All right reserved", padded with soft hyphens (`&shy;`) to break
keyword filters. And it says **"passvvord"**: a double-v homoglyph for "w", aimed at
content filters. The user is told to "keep the same password", which removes the usual
friction of a reset. The goal is simply to type the current password.

## 4. Header analysis

| Item | Value (defanged) | Interpretation |
|---|---|---|
| `Authentication-Results` | `dkim=pass header.d=femsco[.]cam; spf=pass smtp.mailfrom=femsco[.]cam; dmarc=pass (policy=none)` | Authentication is valid for the attacker's own domain. As in [case study 02](02-html-smuggling-invoice.md), passing doesn't mean safe. |
| From | `"IT SUPPORT@example[.]org" <account@femsco[.]cam>` | The display name contains the **recipient's own domain** as an address. This is internal impersonation, and `HDR_DISPLAYNAME_SPOOF` catches it because that domain is the recipient's. |
| Reply-To | `no-reply.scan@example[.]org` | It points back to the victim's domain, so replies look "internal" and the lure stays consistent. `HDR_REPLYTO_MISMATCH`. |
| Received | `authenticated-user` → `mail.femsco[.]cam [27.100.36[.]53]` → receiving MX | A send from the attacker's own mail server, using an authenticated submission (ESMTPSA). That's typical of a compromised or rented small-business mail host. |
| `.cam` TLD | — | Cheap and heavily abused, but not in PhishLens's suspicious-TLD list. |

## 5. URL analysis

| Item | Result |
|---|---|
| Extracted | `hxxps://pub-c5260e9867f14836bdb2b216c55ac900[.]r2[.]dev/Javadev5.html#victim@example.org` (HTML `href` + text part, same URL) |
| `URL_ABUSED_HOSTING` | Cloudflare R2 public bucket: free, HTTPS by default, on a reputable parent domain. `*.r2.dev` is on the never-allowlist, so it's always looked up. |
| ML URL model | **0.78 (high)** for `r2[.]dev`. Like `workers.dev` in case study 02, this is a *platform prior*: the model only sees the registered domain and TLD. |
| Fragment | `#victim@example.org`. The kit reads `location.hash` to pre-fill the username. Fragments are never sent to the server, which also keeps the victim's address out of the web logs. |

PhishLens never visited the page. VirusTotal's own scan history (below) shows it was a
credential-harvest page at the time.

## 6. Threat intel (live, 2026-11-28)

| IOC | VirusTotal (as of 2026-11-28) | Last VT analysis | Notes |
|---|---|---|---|
| URL `hxxps://pub-c5260e…[.]r2[.]dev/Javadev5.html` | **malicious, 12/92 engines** | 2024-02-15 08:44 UTC | ≥ 3 engines for a URL → `INTEL_VT_MALICIOUS` and the force-malicious floor |
| domain `femsco[.]cam` | **malicious, 4/92** | 2026-11-21 | ≥ 3 for a domain |
| ip `27.100.36[.]53` | clean, 0/92 | 2025-08-31 | sending IP, no reputation |
| domain `example[.]org` | clean, 0/92 | 2026-11-27 | sanitization artifact (see §2) |

**The URL was already known before the email arrived.** VirusTotal's last analysis of the
URL is from 08:44 UTC on 15 February 2024. The message reached the corpus mailbox at 12:52
UTC the same day, about four hours later. A gateway doing live URL reputation at delivery
time would have caught it. A real-time intel check at triage time is the single
highest-value step for this kind of mail. abuse.ch (URLhaus) wasn't checked: the live
abuse.ch integration is still pending a key.

## 7. PhishLens output (live intel)

```text
$ phishlens analyze samples/real/nazario-2024-057.eml
 MALICIOUS   96/100
Threat intel: full coverage.
Overrides: force_malicious: INTEL_VT_MALICIOUS
1. VirusTotal: 12/92 engines flag hxxps://pub-c5260e9867f14836bdb2b216c55ac900[.]r2[.]dev/Javadev5.html
2. Display name "IT SUPPORT@example[.]org" shows support@example[.]org but From domain is femsco[.]cam
3. ML model: 0.78 phishing probability for hxxps://pub-c5260e…[.]r2[.]dev/Javadev5.html
```

| Finding | Category | Base | × | Applied |
|---|---|---:|---:|---:|
| INTEL_VT_MALICIOUS (URL 12/92; domain 4/92 counted once) | intel | 40 | 1.0 | 40 |
| HDR_DISPLAYNAME_SPOOF | header | 25 | 1.0 | 25 |
| HDR_REPLYTO_MISMATCH | header | 15 | 0.5 | 8 |
| ML_URL_PHISHY (high) | url | 20 | 1.0 | 20 |
| URL_ABUSED_HOSTING | url | 5 | 0.5 | 3 |
| **Total** | | | | **96** |

Offline the intel row disappears: 25 + 8 + 20 + 3 = **56, suspicious**.

## 8. IOCs

| Type | Value (defanged) | Context |
|---|---|---|
| url | `hxxps://pub-c5260e9867f14836bdb2b216c55ac900[.]r2[.]dev/Javadev5.html` | credential-harvest page (R2 bucket) |
| domain | `femsco[.]cam` | sending domain (SPF/DKIM/DMARC pass) |
| ip | `27.100.36[.]53` | sending server `mail.femsco[.]cam` |
| email | `account@femsco[.]cam` | envelope and header sender |

## 9. MITRE ATT&CK

| Technique | Where |
|---|---|
| T1566.002 Phishing: Spearphishing Link | the "Activate Same Password" button |
| T1598.003 Phishing for Information: Spearphishing Link | credential collection |
| T1656 Impersonation | "IT SUPPORT@\<victim domain\>" display name and Reply-To |
| T1583.006 Acquire Infrastructure: Web Services | public Cloudflare R2 bucket |
| T1584 / T1585 | the sending host looks compromised or rented (authenticated submission on a small-business domain) |

## 10. Response actions

1. Quarantine the message tenant-wide and search the mail logs for `femsco.cam`, the IP and
   `r2.dev` links received on the same day.
2. Block the exact R2 bucket hostname at the proxy. Block `femsco.cam` as a sender domain.
3. **If anyone clicked, reset their password, revoke their sessions and re-register MFA.**
   The lure asks for the *current* password, so treat any submission as a full compromise.
   (PhishLens didn't list this action here; see the gaps below.)
4. Report the bucket to Cloudflare abuse. Tell users that IT never asks them to "keep the
   same password".

## 11. Detection gaps and lessons

- **Missed: the credential request.** `CNT_CREDENTIAL_REQUEST` didn't fire. The lure says
  "Enter Same **passvvord**", and the keyword list matches whole phrases, so the double-v
  homoglyph and the broken grammar avoided it. Because that finding was missing, the
  recommended actions also left out "reset credentials", which was the most important one
  here. Fix: normalise `vv`→`w`, `rn`→`m` and soft hyphens before keyword matching, the way
  domains are already normalised for lookalikes. I'm logging this as a roadmap item rather
  than tuning it on the one email I'm writing about.
- **Missed: urgency.** The subject says "ACTION NEEDED", and the list has "action required".
  Small wording variants defeat exact phrase lists. That's why the content category carries
  so few points.
- **Borderline offline.** Without intel the email is "suspicious, 56", four points below
  malicious. The heuristics saw the impersonation, but the strongest evidence was external.
  This matches PhishLens's offline evaluation (recall ≈ 40% at suspicious, see
  [evaluation.md](../docs/evaluation.md)). Offline mode is for triage, and intel finishes the
  job.
- **Action text could be more precise.** For internal impersonation, "report the
  impersonating domain to the brand's abuse contact" isn't the right step: the impersonated
  "brand" is your own organisation. The action rules could tell internal impersonation
  apart from brand impersonation.
- **ML caveat.** 0.78 on `r2[.]dev` is a prior about the platform. It helped here, but it
  would also fire on legitimate R2-hosted links. The abused-hosting finding and the intel
  lookup are the more specific signals.
