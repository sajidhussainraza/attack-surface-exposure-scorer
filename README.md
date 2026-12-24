![Attack Surface Exposure Scorer banner](assets/banner.png)

# Attack Surface Exposure Scorer

Scores external attack surface exposure from an offline service inventory export: risky admin services, plaintext protocols, database ports and end-of-life software increase exposure. No scanning is performed; it audits inventory you already collected.

![Cyber Legends logo](assets/cyber-legends-logo.png)

**Cyber Legends** - Imagin The Possibility - https://cyberlegends.org - info@cyberlegends.org
Author: Sajid Hussain Raza, Co-founder and Director, Cyber Legends, Lahore.
Domain: VAPT | Topics: `attack-surface` `vapt` `exposure-management` `network-security` `python`

## Sample output chart

![Sample chart](assets/chart.png)

## Quick start

No dependencies. Python 3.9+.

```bash
git clone https://github.com/sajidhussainraza/attack-surface-exposure-scorer.git
cd attack-surface-exposure-scorer
python3 src/attack_surface_exposure_scorer/cli.py --demo
python3 src/attack_surface_exposure_scorer/cli.py examples/sample.json --output report.json
```

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## Input format

See `examples/sample.json`. The CLI accepts a JSON file in that shape and prints a JSON report. Use `--output report.json` to save it for audit evidence or GRC tooling.

## Standards mapping

- **CIS Controls v8 3.3 / 13** - Configure access control lists; network monitoring
- **NIST SP 800-53 SC-7** - Boundary protection
- **ISO/IEC 27001:2022 A.8.20 / A.8.21** - Network security and network services

Full table: [docs/standards-mapping.md](docs/standards-mapping.md)

## Why this exists

Security, GRC and audit teams repeat this analysis in spreadsheets before every assessment. This tool makes it repeatable, testable and evidence-friendly: same input, same output, every time.

## Responsible use

Use only on systems and data you own or are authorized to assess. This tool performs no scanning and makes no network calls. Outputs support professional judgement; they do not replace a certified auditor, assessor or legal advice.

## License

MIT - see [LICENSE](LICENSE). Security reports: [SECURITY.md](SECURITY.md).
