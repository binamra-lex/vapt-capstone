# NovaPay reporting

Turns `findings.json` into a polished, client-ready PDF — a cover page,
executive summary with a severity breakdown, scope, methodology, a
findings summary table, one detailed write-up per finding (with its CWE,
OWASP mapping, proof of concept, impact, and remediation), and a
remediation roadmap grouped by severity.

## Running it

```bash
pip install reportlab
python3 generate_report.py --findings findings.json --out output/NovaPay_Pentest_Report.pdf
```

## Using this for your own practice runs

`findings.json` already contains all 23 findings from every phase of this
project (web, API, network/infra, mobile) with full descriptions, proof of
concept steps, impact, and remediation for each — pulled directly from
`docs/vulnerabilities.md`. Edit the `engagement` block at the top (tester
name, date) and regenerate, or trim/add entries to `findings` if you want
to practice writing up a finding in this same format yourself.

## What was actually checked before calling this "done"

The generated PDF was rendered to images and visually inspected page by
page, not just generated and assumed correct. That caught two real layout
bugs that are now fixed:

1. The findings summary table initially used plain strings instead of
   `Paragraph` objects for cell content — long titles wrapped onto a second
   line, but the row height didn't expand, so the wrapped text overlapped
   the row below it. Fixed by wrapping every cell in a `Paragraph`.
2. The "Proof of Concept" code-style box's background color slightly
   overlapped the label above it due to how `borderPadding` is applied.
   Fixed with `spaceBefore` on that style.
