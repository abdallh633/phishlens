# Scoring

PhishLens turns findings into an explainable **0–100 score** and a verdict:
**clean** (0–29), **suspicious** (30–59) or **malicious** (60+). Every report shows how the
number was reached (the score breakdown), the top three reasons, and how complete the threat
intel was.

The engine (`src/phishlens/scoring/engine.py`) is deterministic and pure: same findings, same
weights, same score. All points live in one file, [`src/phishlens/scoring/weights.yaml`](../src/phishlens/scoring/weights.yaml).

## The algorithm

1. **Drop `info` findings.** They are worth 0 points but still appear in reports, under
   "Context (downgraded / informational)". Downgrades include ESP click trackers, a brand's own
   marketing domains in mail that passes DMARC, QR codes pointing to the sender's own
   organisation, and below-threshold VirusTotal hits.
2. **Count each finding ID once**, using the instance with the highest points. Two
   `URL_LOOKALIKE` findings (say, the From domain and a link) score once; the second is
   evidence only. The breakdown shows the number of instances.
3. **Diminishing returns per category.** Within each category (auth, header, url, attachment,
   content, intel), sort contributions by points (descending) and apply
   `category_multipliers`: 1st × 1.0, 2nd × 0.5, 3rd and later × 0.25. Each contribution is
   rounded **half-up** (7.5 → 8). One noisy category can't max out the score on its own.
4. **Sum and cap at 100.** The uncapped sum is reported as `raw_total`.
5. **Overrides.** If any `force_malicious` finding is present (`INTEL_VT_MALICIOUS`,
   `INTEL_URLHAUS_HIT`, `INTEL_MALWAREBAZAAR_HIT`), the verdict is `malicious` and the score is
   raised to at least `force_malicious_score_floor` (80). A known-bad indicator is decisive
   whatever the heuristics say.
6. **Verdict** from `verdict_thresholds` (`suspicious: 30`, `malicious: 60`).

### Severity-dependent points

A value in `points:` is either a plain integer (the same at any severity) or a per-severity
override:

```yaml
ATT_MACRO: {default: 25, critical: 35}   # critical when auto-exec macros (AutoOpen…) exist
```

The detector decides the severity; the weights file decides what that severity is worth.
`info` is always 0, whatever the file says.

## Worked example: `tests/fixtures/html_mismatch.eml` (offline)

A fake "PayPal" message from `paypa1-account.com` that fails DMARC, has a Reply-To on
`paypal-resolution-center.com`, and a link whose text shows `https://paypal.com` but points
to `secure-login.paypa1-account.com`.

| Finding | Category | Base | Rank in category | × | Points |
|---|---|---:|---:|---:|---:|
| AUTH_DMARC_FAIL | auth | 25 | 1 | 1.0 | 25 |
| HDR_DISPLAYNAME_SPOOF | header | 25 | 1 | 1.0 | 25 |
| URL_LOOKALIKE (2 instances) | url | 25 | 1 | 1.0 | 25 |
| CNT_CREDENTIAL_REQUEST | content | 10 | 1 | 1.0 | 10 |
| URL_TEXT_MISMATCH | url | 20 | 2 | 0.5 | 10 |
| HDR_REPLYTO_MISMATCH | header | 15 | 2 | 0.5 | 8 (7.5 ↑) |
| AUTH_SPF_SOFTFAIL | auth | 10 | 2 | 0.5 | 5 |
| CNT_URGENCY | content | 5 | 2 | 0.5 | 3 (2.5 ↑) |
| **Raw total** | | | | | **111** |

Score = min(100, 111) = **100** → **MALICIOUS**. No overrides apply (no intel was run).
(This table is `--no-ml`. With the bundled ML model, `ML_URL_PHISHY` scores the lure URL 0.98
and joins the `url` category at 20 base points; ties sort by ID, so it takes the × 0.5 slot
(10) and `URL_TEXT_MISMATCH` moves to × 0.25 (5): the url category goes from 35 to 40 and the
raw total to 116. That is the correlated-signal discount described below.)
Intel coverage: **none**, so every report says "Score computed without threat intel."

Even without the cap, two categories alone (auth 30 + header 33) exceed the malicious
threshold, so the verdict doesn't hinge on any single finding.

The [examples](examples/) show the same email as JSON, Markdown and HTML.

## Why the ML finding shares the `url` category

`ML_URL_PHISHY` (20 points in the high band, 10 in the medium band) is deliberately in the
**`url`** category, not a category of its own. The model and the URL heuristics look at the
same signal, the URL string, so their outputs are correlated:

- **When URL heuristics already fired** (lookalike domain, text mismatch, IP host, …), the ML
  finding mostly repeats what they found. It ranks second or later in the category and the
  diminishing multiplier (× 0.5, × 0.25) discounts it, as it should for redundant evidence.
- **When no URL heuristic fired**, the ML finding is first in the category and counts in
  full. That is exactly the case where ML adds value: a phishing URL the rules miss.

A separate `ml` category would let correlated evidence count twice at full value and inflate
scores for obvious phish without helping the hard cases.

## Why there are no negative ("trust") points

Passing SPF, DKIM and DMARC proves **who sent** a message, not that it is **safe**. Attackers
register their own lookalike domains and authenticate them perfectly, and compromised
legitimate accounts pass every check. Subtracting points for "passed authentication" would
reward exactly the phishing that is hardest to spot. Instead, legitimate patterns are handled
where the evidence is: detectors **downgrade** specific findings to `info` / 0 points when the
context explains them (a DMARC-authenticated brand linking its own marketing domain, a
newsletter's ESP click tracker). Those downgrades stay visible in the report.

## Intel coverage

| Coverage | Meaning | What the report says |
|---|---|---|
| `full` | Intel ran, and every looked-up IOC got an answer (allowlisted IOCs are deliberate, not gaps). | "Threat intel: full coverage." |
| `partial` | Some IOCs were skipped (rate-limit or lookup budget, max lookups) or errored, or a provider was disabled. | "Threat intel: partial — some lookups were skipped or failed." |
| `none` | Offline (`--offline`) or no API keys configured. | "**Score computed without threat intel.**" |

A **clean verdict with coverage `none`** is the weakest kind of clean. The recommended actions
then tell the analyst to re-run with intel before closing the ticket.

## Tuning the weights

```bash
cp src/phishlens/scoring/weights.yaml my-weights.yaml   # edit it
phishlens analyze mail.eml --weights my-weights.yaml
```

The file is validated with pydantic. A missing or unknown finding ID, negative points,
increasing multipliers, `malicious <= suspicious` thresholds or an unknown key all fail
with a clear message and exit code 2. Every finding ID must have a weight, and every weight
must belong to a real finding.

Tips:
- Raise a finding's points if your environment never sees it legitimately (e.g.
  `URL_ABUSED_HOSTING` if nobody uses Google Forms).
- Lower `HDR_RETURNPATH_MISMATCH` / `AUTH_DKIM_DOMAIN_MISALIGNED` further if most of your mail
  comes through ESPs.
- `intel_thresholds` controls how many VirusTotal engines count as suspicious / malicious per
  IOC type.
- Run the calibration tests after a change: `pytest tests/test_scoring.py`. They pin the
  verdicts of known-benign and known-phishing fixtures.

### Calibration history

| Version | Change | Why |
|---|---|---|
| 0.4.0 | `ATT_DOUBLE_EXT` 35 → 50 | An executable disguised as a document has practically no legitimate use; `attachment_double_ext.eml` scored only 58 (suspicious). |
| 0.4.0 | `ATT_HTML_CREDENTIAL_FORM` 20 → 50 | A login form inside an attachment is a phishing page by construction; `html_login_attachment.eml` scored only 30. |
| 0.4.0 | `HDR_DISPLAYNAME_SPOOF` 20 → 25 | Brand impersonation in the display name is a core phishing technique; `freemail_brand.eml` ("Netflix Billing" on gmail) scored 28 (clean). |

## Known limitations

- **Weights are expert-chosen, not learned.** They are calibrated on a small set of crafted
  fixtures, not on a labelled corpus. Phase 5 adds an ML URL classifier as one more finding,
  but the score itself stays rule-based and explainable.
- **The cap hides the margin.** A score of 100 can mean raw 101 or raw 300; `raw_total` in the
  JSON report shows the difference.
- **Category boundaries matter.** Findings in different categories add up at full value,
  while findings in the same category have diminishing returns. A new finding's category
  affects how much it adds.
- **Heuristics can be evaded** (e.g. clean infrastructure, no links, a phone number instead
  of a URL). A clean verdict is the absence of known signals, not proof of safety,
  especially with intel coverage `none`.
- **Context findings are invisible to the score by design.** A downgraded finding never adds
  points, even if the downgrade context was wrong (e.g. a compromised ESP account).
