# PhishLens

**Got a suspicious email? PhishLens tells you if it's phishing, and explains why.**

You give it an email file (`.eml`). It reads the headers, the links, the attachments and the
text, then gives you a simple answer: **clean**, **suspicious** or **malicious**, with a
score from 0 to 100. Every point in that score comes with a plain reason, so you never have
to trust a black box.

And it's safe: PhishLens **never clicks a link and never opens an attachment.**

[![CI](https://github.com/abdallh633/phishlens/actions/workflows/ci.yml/badge.svg)](https://github.com/abdallh633/phishlens/actions/workflows/ci.yml)
[![CodeQL](https://github.com/abdallh633/phishlens/actions/workflows/codeql.yml/badge.svg)](https://github.com/abdallh633/phishlens/actions/workflows/codeql.yml)
![coverage](https://img.shields.io/badge/coverage-98%25-brightgreen)
![python](https://img.shields.io/badge/python-3.11%20%7C%203.12-blue)
[![license](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![release](https://img.shields.io/github/v/release/abdallh633/phishlens)](https://github.com/abdallh633/phishlens/releases)

![PhishLens checking a fake Microsoft 365 email](docs/images/terminal.png)

## Who is it for?

- **SOC analysts** who get "is this email safe?" tickets all day and want a fast, clear first
  opinion.
- **Students and blue-teamers** who want to learn what makes an email look like phishing.
- **Anyone** who wants to check a strange email without risking a click.

## Try it in 1 minute

You need Python 3.11 or newer.

```bash
pip install "phishlens[ml] @ git+https://github.com/abdallh633/phishlens"
git clone https://github.com/abdallh633/phishlens && cd phishlens
phishlens analyze samples/01_m365_credential_harvest.eml --offline
```

You'll see something like this:

```text
 MALICIOUS   100/100
1. DMARC failed for micr0soft-365[.]com
2. Display name says "Microsoft 365" but the sender is micr0soft-365[.]com
3. The domain imitates a known brand: looks like microsoft[.]com
...
```

Want a nice report you can open in a browser? Add `--format html -o reports/`.

**Check your own email:** in Gmail choose *⋮ → Download message*, or in Outlook choose
*File → Save as*. Then run `phishlens analyze my-email.eml`. Nothing in the email gets
opened or run.

## What does it check?

| Area | What it looks for (examples) |
|---|---|
| **Sender** | SPF / DKIM / DMARC failures, a fake display name ("PayPal" sent from a random domain), Reply-To going somewhere else |
| **Links** | lookalike domains (`micr0soft`), hidden real links behind innocent text, IP-address links, URL shorteners, free hosting that attackers love |
| **Attachments** | `invoice.pdf.exe` tricks, Office macros, HTML files with fake login pages, HTML smuggling, password-protected ZIPs |
| **QR codes** | QR codes in images that lead to login pages ("quishing") |
| **Wording** | pressure ("act now!"), asking for your password, asking for gift cards or money transfers (English and Arabic) |
| **Extra help (optional)** | checks links, domains and file hashes against VirusTotal and abuse.ch, plus a small machine-learning model that scores domains |

There are 30+ checks in total. Each one is described, with its points and its MITRE ATT&CK
technique, in [docs/detections.md](docs/detections.md).

## How is the score calculated?

1. Every check that fires adds points (a failed DMARC is worth more than a single "urgent"
   word).
2. Similar clues don't pile up forever: the 2nd clue of the same kind counts half, the 3rd a
   quarter.
3. The score stops at 100. If a threat-intel service already knows the link or file is bad,
   the score jumps to at least 80.
4. **30 or more = suspicious. 60 or more = malicious.**

Passing SPF/DKIM/DMARC gives **no bonus points**. Attackers can set those up on their own
domains in five minutes. Full details: [docs/scoring.md](docs/scoring.md).

## Example reports

| Email | Result | Report |
|---|---|---|
| Fake Microsoft 365 "mailbox full" message | 🔴 malicious 100 | [HTML](docs/examples/01_m365_credential_harvest.html) · [Markdown](docs/examples/01_m365_credential_harvest.md) · [JSON](docs/examples/01_m365_credential_harvest.json) |
| Fake "set up MFA again" QR code | 🔴 malicious | [HTML](docs/examples/03_quishing_mfa.html) · [Markdown](docs/examples/03_quishing_mfa.md) |
| A normal newsletter with 30+ links | 🟢 clean 0 | [HTML](docs/examples/06_legit_newsletter.html) · [Markdown](docs/examples/06_legit_newsletter.md) |

![HTML report](docs/images/report-html.png)

The [`samples/`](samples/) folder has 7 harmless practice emails (5 phishing types and 2
legitimate ones that must stay clean), plus one **real** 2024 phishing email with personal
details removed.

## How well does it work?

I tested it **offline** (no threat intel) on real email: 403 real phishing emails and 750
legitimate ones.

- When PhishLens says **malicious**, it was right **100%** of the time.
- When it says **suspicious or worse**, it was right **97%** of the time.
- It flags **1%** of everyday email by mistake, and about **22%** of "hard" legitimate email
  (heavy marketing mail that looks a lot like spam).
- Offline, it catches about **42%** of phishing.

Why not more? Many real phishing emails come from domains the attacker owns, pass every
authentication check, and contain no obvious trick. Those are exactly the ones threat intel
catches. In [case study 03](case-studies/03-real-phish-2024.md), a real email scores
"suspicious, 56" offline and "malicious, 96" once VirusTotal is turned on.

Full numbers and method: [docs/evaluation.md](docs/evaluation.md). The ML model's strengths
and limits: [docs/ml-model.md](docs/ml-model.md).

## Is it safe to use?

- 🔗 **Links are never visited.** They are only read as text.
- 📎 **Attachments are never opened, run or saved.** They're inspected in memory.
- 🔒 **Dangerous links are "defanged"** in reports (`hxxps://evil[.]com`) so nobody clicks them
  by accident.
- 🌐 **With `--offline`, nothing leaves your computer.** With threat intel on, only links,
  domains, IPs and file *hashes* are looked up. File contents are never uploaded.

PhishLens helps you decide faster. It doesn't replace your mail filter or your judgment. See
[SECURITY.md](SECURITY.md).

## Turning on threat intel (optional)

1. Get a free API key from [VirusTotal](https://www.virustotal.com/) (and optionally
   [abuse.ch](https://auth.abuse.ch/)).
2. Copy `.env.example` to `.env` and paste your keys there. `.env` is never committed.
3. Run `phishlens analyze my-email.eml` without `--offline`.

More in [docs/intel.md](docs/intel.md).

## Useful options

| Option | What it does |
|---|---|
| `--offline` | No internet at all |
| `--format html` / `md` / `json` | Save a report instead of (or as well as) terminal output |
| `-o reports/` | Where to save the reports |
| `--export-iocs iocs.csv` | Save the bad links, domains and hashes for block lists |
| `--no-ml` | Turn off the machine-learning model |
| `--fail-on malicious` | Exit with code 1 if the email is malicious (useful in scripts) |

You can also point it at a whole folder: `phishlens analyze samples/ --offline`.
All options: `phishlens analyze --help`.

## Using Docker

```bash
docker build -t phishlens .
docker run --rm -v "$PWD:/data" phishlens analyze /data/samples/03_quishing_mfa.eml --offline
```

The Docker image includes everything, including QR-code reading.

## Case studies

Full analyst write-ups, step by step:

1. [Fake Microsoft 365 "mailbox full" email](case-studies/01-m365-credential-harvest.md)
2. [Invoice with a dangerous HTML attachment, from a domain that passes DMARC](case-studies/02-html-smuggling-invoice.md)
3. [A real 2024 phishing email, checked live on VirusTotal](case-studies/03-real-phish-2024.md),
   including what PhishLens missed

## For developers

```bash
pip install -e ".[dev,ml]"
ruff check . && ruff format --check . && mypy src && pytest --cov=phishlens
```

Tests never touch the internet. Want to add a new check? See
[CONTRIBUTING.md](CONTRIBUTING.md). The project was built in planned phases, and the plan and
the log are in [docs/dev-log/](docs/dev-log/).

## What's next

- Catch tricks like `passvvord` (two v's instead of a w) in the wording
- Check how old a sender's domain is
- A simple web interface

## License and credits

MIT, see [LICENSE](LICENSE). Thanks to the public datasets used for training and testing:

- **PhiUSIIL Phishing URL Dataset**, Prasad & Chandra (2024), UCI ML Repository, CC BY 4.0
- **Nazario phishing corpus** (2024), José Nazario, CC BY 4.0, including the one sanitized
  email in `samples/real/`
- **SpamAssassin public corpus**, Apache SpamAssassin project

None of these datasets are included in this repository, except that one sanitized email.
