# Case study 01: Microsoft 365 "mailbox full" credential harvest

> Sample: [`samples/01_m365_credential_harvest.eml`](../samples/01_m365_credential_harvest.eml)
> (synthetic, inert). Analysed with PhishLens 1.0.0, offline (no threat intel), on 2026-11-28.

## 1. Summary

**Verdict: malicious, 100/100** (offline; with threat intel the score can't go lower).

A message claiming to come from "Microsoft 365" warns that the recipient's mailbox is
99% full and that held mail will be deleted within 24 hours. A single button labelled
`https://outlook.office365.com/storage` actually leads to a host under
`mailbox-quota-micr0soft[.]com`, a homoglyph lookalike of `microsoft.com` with a zero in place of the "o".
The sending domain is a second lookalike, `micr0soft-365[.]com`, and the receiving server
recorded **SPF fail and DMARC fail**. Every independent layer (authentication, sender identity,
link target, wording) points the same way. That's why the score saturates even without
threat intel.

## 2. Scenario and lure

Storage-quota warnings are one of the most common Microsoft 365 lures, because they're
routine, they create time pressure ("held messages will be deleted") and they make it seem
natural to "sign in to fix it". The goal is to harvest credentials. The landing page would be
a cloned Microsoft sign-in page, typically an adversary-in-the-middle kit that also relays
the MFA prompt. The message is personalised with the recipient address and "Example Corp
users", which is cheap to do at scale and raises the click rate.

## 3. Header analysis

| Header | Value (defanged) | Interpretation |
|---|---|---|
| `Authentication-Results` | `spf=fail … dkim=none … dmarc=fail action=quarantine header.from=micr0soft-365[.]com` | The receiving server (`mx1.example.com`) already rejected the sender's claims. DMARC failing for the visible From domain is the strongest single header signal. |
| From | `"Microsoft 365" <no-reply@micr0soft-365[.]com>` | The display name claims a brand that doesn't own the domain. The domain is a lookalike. |
| Return-Path | `bounce-7f3a9c@mx-relay[.]quota-notify[.]example[.]net` | The envelope sender is a third, unrelated domain: a bulk relay. |
| Received chain | `localhost [198.51.100.23]` → `mx-relay.quota-notify…[203.0.113.45]` → `mx1.example.com` | Two hops, with no Microsoft infrastructure anywhere. Real Microsoft 365 notifications come from `*.outbound.protection.outlook.com`. |

PhishLens takes SPF, DKIM and DMARC from the topmost `Authentication-Results` header that
reports them. It does this deliberately: it reads what *your* gateway concluded, rather than
re-verifying DKIM with DNS lookups, which are off by default.

## 4. URL analysis

Two URLs were extracted (the HTML button and the same link in the text part). Neither was
visited.

- **`URL_TEXT_MISMATCH`:** the anchor text is a full URL on `outlook.office365.com`, but the
  `href` goes to `outlook-office365.mailbox-quota-micr0soft[.]com`. The attacker put the real
  brand host in the *subdomain*, so a quick hover still shows "outlook-office365".
- **`URL_LOOKALIKE`:** both `micr0soft-365[.]com` and `mailbox-quota-micr0soft[.]com` become
  `microsoft` after confusable normalisation (`0` → `o`), with a raw edit distance of 1.
  The finding fires twice but **counts once** ("+0 · counted once"), so one lure can't inflate
  the score.
- **ML URL model:** 0.62 for the registered domain `mailbox-quota-micr0soft[.]com`. That's the
  medium band (≥ 0.51) and below the high threshold (0.69). The shipped model only sees the
  registered domain and TLD, so a long `.com` name with a brand token is suspicious but not
  conclusive. That's the expected behaviour of a deliberately narrow model (see the
  [model card](../docs/ml-model.md)).

## 5. Threat intel

Not run (`--offline`). The lookalike domains are invented for this sample, so live lookups
would return "unknown". In a real incident, run with `--refresh`: PhishLens would look up the
link URL, both lookalike domains and the relay IP on VirusTotal (lookup only, never a submit)
and on URLhaus. Any `INTEL_*_HIT` forces the verdict to malicious with a floor of 80.

## 6. PhishLens output

```text
$ phishlens analyze samples/01_m365_credential_harvest.eml --offline
 MALICIOUS   100/100
Score computed without threat intel.
1. DMARC failed: dmarc=fail for header.from micr0soft-365[.]com
2. Display name impersonates another sender: display name "Microsoft 365" but From
   domain is micr0soft-365[.]com (not a microsoft domain)
3. Domain imitates a known brand: From domain micr0soft-365[.]com resembles microsoft[.]com
```

| Finding | Category | Base | × | Applied |
|---|---|---:|---:|---:|
| AUTH_DMARC_FAIL | auth | 25 | 1.0 | 25 |
| AUTH_SPF_FAIL | auth | 20 | 0.5 | 10 |
| HDR_DISPLAYNAME_SPOOF | header | 25 | 1.0 | 25 |
| HDR_RETURNPATH_MISMATCH | header | 5 | 0.5 | 3 |
| URL_LOOKALIKE | url | 25 | 1.0 | 25 |
| URL_TEXT_MISMATCH | url | 20 | 0.5 | 10 |
| ML_URL_PHISHY (medium) | url | 10 | 0.25 | 3 |
| CNT_CREDENTIAL_REQUEST | content | 10 | 1.0 | 10 |
| CNT_URGENCY | content | 5 | 0.5 | 3 |
| **Total** (raw 114, capped) | | | | **100** |

The per-category multipliers (1st 1.0, 2nd 0.5, 3rd+ 0.25) are why three URL findings add
38 points, not 55. Correlated evidence is discounted on purpose.

## 7. IOCs

| Type | Value (defanged) | Context |
|---|---|---|
| url | `hxxps://outlook-office365[.]mailbox-quota-micr0soft[.]com/owa/storage/upgrade?tenant=example.com&uid=7f3a9c` | credential-harvest link (HTML button + text) |
| domain | `mailbox-quota-micr0soft[.]com` | link domain (lookalike) |
| domain | `micr0soft-365[.]com` | From domain (lookalike) |
| domain | `quota-notify[.]example[.]net` | envelope sender / relay |
| ip | `203[.]0[.]113[.]45` | sending relay (first external hop) |

`--export-iocs iocs.csv` writes the same list with **raw** values for block lists, plus a
header warning that the file contains live indicators.

## 8. MITRE ATT&CK

| Technique | Where |
|---|---|
| T1566.002 Phishing: Spearphishing Link | the lure link |
| T1598.003 Phishing for Information: Spearphishing Link | credential collection is the goal |
| T1583.001 Acquire Infrastructure: Domains | two lookalike domains registered for the campaign |
| T1656 Impersonation | "Microsoft 365" display name and branding |
| T1036 Masquerading (link text) | brand host shown as anchor text and subdomain |

## 9. Response actions

1. Quarantine the message tenant-wide and keep the original `.eml` as evidence.
2. Block both lookalike domains and the link host at the proxy or DNS filter. Search the mail
   logs for the sender, the relay IP and the link domain to find other recipients.
3. For anyone who clicked, check the sign-in logs for new sessions from unfamiliar IPs. If
   credentials were entered, reset the password, revoke sessions and refresh tokens,
   re-register MFA, and check for new inbox rules (forwarding or deletion), a classic
   follow-on of AiTM compromise.
4. Report the lookalike domains to the registrar and to Microsoft.
5. Tell the users who were targeted. Storage-quota lures recur, so this is a good awareness
   example.

## 10. Detection gaps and lessons

- **The verdict didn't need intel or ML.** Authentication plus identity plus link mismatch is
  enough. That's the point of layered, explainable heuristics: the ML finding added only 3
  points.
- **What PhishLens can't see:** the landing page. By design it never fetches URLs, so it
  can't confirm a cloned login page or an AiTM proxy. A sandboxed URL detonation (outside
  PhishLens) or intel would cover that.
- **A variant that would score lower:** the same lure sent from a compromised legitimate
  mailbox (SPF/DKIM/DMARC *pass*) with a link to a freshly registered, non-lookalike domain
  would lose about 70 points of header and lookalike evidence. It would then rest on the link
  text mismatch, the wording and ML. Case study 02 shows that DMARC-passing scenario.
- **Improvement idea:** a "brand host in subdomain" rule (`outlook-office365.<other>.com`)
  would catch the subdomain trick directly, even without a homoglyph.
