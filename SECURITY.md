# Security policy

## Reporting a vulnerability

Please **don't open a public issue** for a security problem. Report it privately through
GitHub's **"Report a vulnerability"** button (Security → Advisories) on this repository.
Include the PhishLens version, the command you ran, and a minimal, sanitized reproduction:
no real emails, no live malware, no API keys.

You can expect an acknowledgement within 7 days. Fixes for confirmed issues are released as
a patch version and credited in the changelog, unless you prefer to stay anonymous.

Supported versions: the latest `1.x` release.

## Scope

PhishLens is a **triage aid, not a security boundary**. A "clean" verdict means "nothing
PhishLens checks fired", not "this email is safe". Don't use it as the only control that
decides whether mail is delivered or opened.

In scope, for example:
- an email that makes PhishLens visit a URL, execute or write an attachment, or upload
  attachment content anywhere (it must never do any of these);
- script injection or active content in the HTML / Markdown reports (attacker-controlled
  fields must always be escaped);
- leaking API keys into output, logs, reports, the cache or the Docker image;
- loading a tampered ML model without `--trust-model`;
- crashes or resource exhaustion caused by a crafted `.eml` (for example, archive bombs).

Out of scope: detection misses and false positives. Those are normal detection bugs, so use
the "False positive / false negative" issue template.

## Design notes for reviewers

- Extracted URLs are only ever sent to reputation APIs, as lookups (VirusTotal `GET`,
  abuse.ch lookups); they're never fetched. Attachments are hashed and parsed in memory.
- Human-readable output is defanged. The JSON keeps raw values, because SIEMs need them.
- The HTML report has no JavaScript, a strict CSP, autoescaping and no live IOC links.
- Model files are code (pickle). The bundled model is SHA-256-checked against its manifest,
  and custom models need `--trust-model`.
- Tests block sockets and blank API keys. CI runs CodeQL, pip-audit and bandit.
