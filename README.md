# PhishLens

> Phishing email analysis & detection tool — **work in progress** (v0.1.0, Phase 1 of 6).

PhishLens takes a `.eml` file and extracts the evidence an analyst needs: SPF/DKIM/DMARC
results, the Received hop chain, URLs (defanged, wrappers unwrapped), attachments (hashes,
true file type, risk flags) and QR-code URLs. Detections, threat-intel enrichment, ML URL
scoring and HTML/Markdown/JSON reports are coming in later phases — see [PLAN.md](PLAN.md).

## Quickstart (current state)

```bash
pip install -e ".[dev]"
phishlens parse tests/fixtures/html_mismatch.eml
phishlens parse tests/fixtures/html_mismatch.eml --json
```

## Safety

PhishLens never fetches extracted URLs and never executes or writes attachments to disk.
All IOCs are defanged in human-readable output.

## License

MIT — see [LICENSE](LICENSE).
