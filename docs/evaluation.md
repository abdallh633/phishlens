# Email-level evaluation

Fixture calibration says PhishLens gets crafted examples right. This page measures it on
**real email**: phishing that reached a real mailbox, and real legitimate mail.

## Method

```bash
python scripts/download_eval.py
python scripts/evaluate.py --phish data/eval/nazario/phishing-2024.mbox \
    --benign data/eval/spamassassin/20030228_easy_ham.tar.bz2 \
    --stress data/eval/spamassassin/20030228_hard_ham.tar.bz2      # --limit 500 per set
```

- **Fully offline:** no threat intel, so the comparison is fair and costs no API quota. The
  same emails are analysed **without and with** the ML URL model.
- Up to 500 emails per set, seeded random sample (seed 1337). Results:
  [`docs/eval/results.json`](eval/results.json) (aggregates only: no URLs, no content).
- "Flagged" means verdict ≥ suspicious (score ≥ 30) or ≥ malicious (score ≥ 60).
- **Safety:** the corpora are real and the phishing set contains live malicious links. They
  are read **in memory only** (mbox via `mailbox`, `.tar.bz2` via `tarfile`). Nothing is
  extracted to disk, no link is visited and no attachment is opened. They live in
  `data/eval/` (gitignored) and are never committed.

## Corpora and their biases

| Set | Source | Emails | Bias to keep in mind |
|---|---|---:|---|
| phishing | [Jose Nazario phishing corpus](https://monkey.org/~jose/phishing/), `phishing-2024` (CC BY 4.0) | 403 (all of 2024) | One person's mailbox: phish aimed at `monkey.org` (lots of "monkey.org IT/HR" impersonation); hand-labelled. |
| benign | [SpamAssassin public corpus](https://spamassassin.apache.org/old/publiccorpus/) `20030228_easy_ham` | 500 of 2,500 | From 2002–2003: **no SPF/DKIM/DMARC headers** (so `AUTH_MISSING` fires on every email), mailing-list Reply-To, http links. |
| stress | SpamAssassin `20030228_hard_ham` | 250 (all) | Legitimate mail that *looks* spammy: HTML newsletters, affiliate links, search boxes. |

## Results

At **≥ suspicious**, the operating point for "look at this":

| | Recall (phish) | Precision | F1 | Benign FPR (easy_ham) | Stress FPR (hard_ham) |
|---|---:|---:|---:|---:|---:|
| Heuristics only | 29.5% | 0.984 | 0.454 | 0.4% | 19.2% |
| Heuristics + ML | **42.4%** | 0.972 | **0.591** | 1.0% | 22.4% |

At **≥ malicious** (score ≥ 60):

| | Recall (phish) | Precision | F1 | Benign FPR |
|---|---:|---:|---:|---:|
| Heuristics only | 2.7% | 1.000 | 0.053 | 0.0% |
| Heuristics + ML | 4.7% | 1.000 | 0.090 | 0.0% |

Verdicts (heuristics + ML):

| | clean | suspicious | malicious |
|---|---:|---:|---:|
| phishing (403) | 232 | 152 | 19 |
| easy_ham (500) | 495 | 5 | 0 |
| hard_ham (250) | 194 | 56 | 0 |

**What ML adds:** +52 phishing emails flagged (recall +12.9 points, F1 +0.14) for +3 benign
false positives (FPR 0.4% → 1.0%). The model fires on 35.5% of phishing emails, 0.8% of
easy_ham and 6.4% of hard_ham. In v0.5.0 the hard_ham rate was 15.2%, because a newsletter
with dozens of links gave the model dozens of chances. The per-email control below fixed that
(v1.0.0).

## Per-email ML control (v1.0.0)

The URL model has a per-URL false-positive rate of 0.67% at `t_high`, but an email is judged
on *all* its links. In v0.5.0 the model fired on 15.2% of hard_ham: one link-heavy
newsletter is many tests. Three steps were each measured on the same emails (offline,
heuristics + ML, at ≥ suspicious). Rows marked † are exact replays: the per-domain
probabilities and non-ML findings of every email were collected once, and the variant was
re-scored with the real scoring engine. Every replayed row that was also run end-to-end
matched to the email. The final row is a full `scripts/evaluate.py` run.

| Step | Change | Recall (phish) | easy_ham FPR | hard_ham FPR | **ML fires on hard_ham** |
|---|---|---:|---:|---:|---:|
| *v0.5.0* | every URL is a test (≤ 50 URLs) | 42.4% | 1.0% | 26.8% | 15.2% |
| 1 | one test per registered domain (≤ 50 domains) | 42.4% | 1.0% | 28.4% | 19.6% |
| 2 as briefed | + skip ESP trackers **and** the DMARC-passing sender's own domain | **38.5%** ✗ | 1.0% | 28.4% | 19.6% |
| 2 shipped † | + skip ESP trackers only | 42.4% | 1.0% | 28.4% | 19.6% |
| 3 as briefed | + in emails with > 5 domains, `t_high`..`t_strict` becomes *medium* (with the step-2 sender skip) | 38.5% | 1.0% | 22.8% | 19.6% ✗ |
| 3 shipped † | + in emails with > 5 domains, **only `p ≥ t_strict` raises a finding** | 42.4% | 1.0% | 22.4% | **6.4%** |
| **v1.0.0** (+ `CNT_PAYMENT_REQUEST`) | full run | **42.4%** | **1.0%** | **22.4%** | **6.4%** ✓ |

Acceptance was hard_ham ML firing ≤ 8% with phishing recall dropping by no more than 2
points. The result is 6.4%, with recall unchanged.

What the measurements showed:

- **Step 1 alone raises the firing rate.** Scoring counts `ML_URL_PHISHY` once per email
  anyway, so de-duplicating URLs removes no hits. And the cap of 50 now counts domains instead
  of URLs, so link-heavy emails get *more* distinct domains scored. Step 1 is still right: it
  defines what a "test" is (the model only sees the registered domain), and step 3 depends on
  it.
- **The sender-org skip costs recall and buys nothing here.** 16 phishing emails sent from
  attacker-owned, DMARC-passing domains linked to their own domain, and they lost their ML
  signal. That's case study 02's lesson again: DMARC passing isn't the same as safe. The
  benign corpora are from 2002 and have no DMARC, so the skip couldn't help on them. It stays
  available (`MlPolicy(skip_sender_org=True)`) but is off by default.
- **Demoting to *medium* doesn't reduce firing.** A medium finding still fires (10 points).
  It lowered hard_ham FPR at ≥ suspicious, but not how often the model fires.
- **Where the hard_ham hits were:** 40 of the 49 hard_ham emails where ML fired had more than
  5 scored domains, mostly affiliate and ad-network domains sitting on a calibration plateau
  just above `t_high`. All 143 phishing emails where ML fired had **4 or fewer**. That's why a
  stricter rule for link-heavy mail costs no recall here.

`t_strict` = 0.7765 is the threshold at validation FPR ≤ 0.2%. It was computed without
retraining, by `scripts/compute_t_strict.py`, which re-creates the seeded, domain-grouped
split. Before writing anything, it verifies that the split sizes, the URL count, `t_high` and
`t_medium` all match the manifest. Its measured validation FPR is 0.06%, because isotonic
calibration produces steps.

### Most useful detectors on phishing (firing rate, with ML)

| Finding | Phishing | easy_ham | hard_ham |
|---|---:|---:|---:|
| ML_URL_PHISHY | 35.5% | 0.8% | 6.4% |
| HDR_DISPLAYNAME_SPOOF | 31.3% | 0.0% | 0.8% |
| CNT_URGENCY | 19.1% | 1.8% | 4.8% |
| URL_ABUSED_HOSTING | 17.9% | 0.0% | 0.0% |
| HDR_REPLYTO_MISMATCH | 13.7% | 21.0% | 7.6% |
| HDR_RETURNPATH_MISMATCH | 10.4% | 64.0% | 17.6% |
| AUTH_DKIM_DOMAIN_MISALIGNED | 8.4% | 0.0% | 0.0% |
| CNT_CREDENTIAL_REQUEST | 6.5% | 0.0% | 0.4% |
| CNT_PAYMENT_REQUEST (v1.0.0) | 0.2% | 0.0% | 0.0% |

### Top false-positive drivers on legitimate mail

| Finding | easy_ham | hard_ham | Note |
|---|---:|---:|---|
| AUTH_MISSING | 100% | 100% | Corpus artifact: 2002 mail predates SPF/DKIM/DMARC headers. |
| HDR_RETURNPATH_MISMATCH | 64.0% | 17.6% | Mailing lists and ESPs (low, 5 pts, by design). |
| HDR_REPLYTO_MISMATCH | 21.0% | 7.6% | Mailing lists set Reply-To to the list. |
| RCV_TIME_ANOMALY | 17.6% | 15.6% | 2002 relay clocks. |
| ML_URL_PHISHY | 0.8% | 6.4% | Was 15.2% on hard_ham before the per-email control (see above). |
| URL_FORM_ACTION | 0.0% | 9.6% | Newsletter forms that POST (e.g. subscriptions). |
| URL_TEXT_MISMATCH | 0.0% | 8.0% | Affiliate / click-tracking links showing the merchant's domain. |

## What we changed because of the FP drivers

The first run (heuristics only) found three detector problems on hard_ham. All three fixes are
in `65bc18f`, with tests in `tests/test_eval_tuning.py`:

| Change | Why | hard_ham FPR | easy_ham FPR | Phishing recall |
|---|---|---:|---:|---:|
| *Baseline* | | 42.8% | 0.8% | 29.8% |
| `URL_FORM_ACTION` only for forms that can carry credentials (POST, or password / login-like inputs); GET search boxes → source `html_form_get` | 30% of hard_ham had newsletter search boxes posting to search engines / Amazon | | | |
| `URL_LOOKALIKE`: a brand word only in a *subdomain* of an unrelated org also needs a phishing token | `citi.umich.edu`, `outlook.4team.biz` | | | |
| `HDR_DISPLAYNAME_SPOOF` (a): a bare domain in the display name counts only if it is a known brand | "CNET News.com Daily Dispatch" | 19.2% | 0.4% | **14.1%** ✗ |
| …or the **recipient's own domain** | The previous rule hid real internal impersonation: "monkey.org Server Administrator" sent to a monkey.org mailbox (86 phishing emails) | **19.2%** | **0.4%** | **29.5%** ✓ |

The intermediate step shows why every change was measured on both sides. The display-name rule
first halved phishing recall, and the per-detector firing rates showed why. The final rule
keeps the false-positive reduction and almost all of the recall (−1 email). The Phase 4
fixture calibration still passes, with and without ML.

Not changed: `URL_TEXT_MISMATCH` on affiliate links (8% of hard_ham). Relaxing it would also
weaken the core phishing signal (link text showing one domain, link going to another), and
the ESP-tracker downgrade already covers the modern, DMARC-authenticated equivalent.

## Why recall is "only" 42%

Most missed phishing **passes SPF, DKIM and DMARC** (161 of the 283 misses before ML), using
attacker-owned or compromised domains, and carries no brand lookalike or lure keyword our
lists know. These are exactly the cases threat intel is for: this evaluation runs offline on
purpose. With VirusTotal / URLhaus lookups, `INTEL_*` findings force a malicious verdict on
known-bad URLs and hashes. Recall at ≥ malicious is low (4.7%) because the thresholds are
deliberately conservative: a single heuristic rarely reaches 60 without intel.

## Limitations

- Small and narrow: one phishing mailbox (403 emails, one year) and a 20-year-old benign
  corpus. The benign FPR on modern mail with SPF/DKIM/DMARC will differ (AUTH_MISSING would
  not fire; DMARC downgrades would).
- Offline only: the numbers exclude threat intel, which is PhishLens' strongest signal on
  live campaigns.
- Hand-labelled corpora can contain labelling errors.
- Tuning on these corpora risks overfitting them: changes were limited to clear FP mechanisms,
  each with a test, and verified not to break the fixture calibration.
