---
name: scanner-parser
description: Parse raw scanner output (nmap text, nuclei jsonl) into structured findings JSON ready for pentest-report-generator. Normalizes tool output into the shared findings schema, filters false positives, maps severity. 扫描结果解析。
---

# Scanner Parser（扫描结果解析器）

Scanners give you raw text. Reports need structured findings. This skill parses nmap and nuclei output into the same findings schema used by `pentest-report-generator`, so a scan result can flow straight into a report without manual copy-paste.

## When to use

Use this skill when the user has:
- nmap output (text or XML) with open ports and services
- nuclei jsonl output with template matches
- Scan results that need to become structured findings for a report

Do NOT use for: writing exploit code, generating payloads, or anything offensive.

## Input

Paste the raw scanner output. If you have both nmap and nuclei output, paste both. Also include:
- authorization context (target, client, auth_ref) if available. Without it, ask before processing (see COMPLIANCE.md Gate 1).

The skill handles two formats:
- **nmap**: open ports and service detection. This is asset discovery, not vulnerability proof. Ports become scope context; they are not findings by themselves.
- **nuclei**: template matches in jsonl format. Each line is one result with a severity. These become findings.

## Workflow

1. **Authorization check (Gate 1, declarative)**: confirm the scan target is authorized. No authorization stated → ask for it first.
2. **Parse nmap output** (`references/parser-guide.md`): extract hosts, open ports, service names, versions. Build the asset list. Note: an open port is not a vulnerability. Do not invent CVEs or severity for a plain open port.
3. **Parse nuclei output**: read each jsonl line. Keep lines where the match actually fired. Each result maps to a finding with the template's name and severity.
4. **Evidence discipline (Gate 2)**: a nuclei template hit is machine judgment, not proof. Findings with only matcher-status as evidence get `verification_status: 待人工验证` and do not claim confirmed status. Critical/high findings need manual request/response evidence before they count as report-body findings.
5. **Merge into the shared schema**: produce the findings JSON matching `pentest-report-generator`'s input format (authorization + findings + scope). Reference the schema in `references/parser-guide.md`.
6. **Normalize severity**: map nuclei severity (info/low/medium/high/critical) and keep the original scanner severity as a hint. Findings with no template-based severity (e.g. from nmap) are marked `[待验证]` and go to the appendix, not the main list.
7. **Output**: the structured JSON, plus a one-line note per finding explaining what it is.

## Output format

A findings JSON aligned with the report-generator input schema:

```json
{
  "authorization": {
    "target": "[scope from scan]",
    "client": "[from context]",
    "auth_ref": "[from context]",
    "test_period": "[from context]",
    "scope": "[hosts and ports found]"
  },
  "findings": [
    {
      "id": "F-001",
      "name": "[finding name from template]",
      "location": "[host:port/url]",
      "severity": "[normalized]",
      "cvss": "[only if evidence supports it, else omit]",
      "owasp": "[if mapped]",
      "description": "[what the template matched]",
      "evidence": "[matched-at / extracted info, redacted]",
      "impact": "[what an attacker could do]",
      "fix": "[remediation if known]"
    }
  ],
  "scope": {
    "assets": ["[host:port list from nmap]"],
    "tools": ["nmap", "nuclei"]
  }
}
```

Rules:
- Findings from nuclei carry their template severity. Findings inferred from nmap port scans alone are `[待验证]`.
- Evidence extracted from scan output may contain sensitive data (internal IPs, session strings). Redact per `evidence-sanitizer` rules before output.
- Never invent CVEs, CVSS scores, or impacts that the scan output does not support.

## Notes

- An open port is a lead, not a vulnerability. Let the scanner say what it detected; don't fill gaps with assumptions.
- nuclei jsonl can be noisy. Templates that matched but have `matcher-status: false` are not findings. Filter them out.
- When nmap and nuclei overlap (same host), merge into one finding rather than duplicating.
- Keep the schema compatible with `pentest-report-generator` so the JSON feeds straight in. See `parser-guide.md` for field mapping.
- **Gate 3, content red lines**: output describes what the scanner detected. Never include the scanner's attack payloads or matcher details in the evidence, and never write exploit steps.
- **Gate 4**: this skill parses scan output; it does not produce reproduction steps or exploitation instructions. Parsing and describing a scan result is not the same as telling someone how to attack.
- **Never invent data**: no fabricated CVE numbers, CVSS scores, or impacts. If the scan output doesn't say it, the finding doesn't claim it.

## Examples

See `examples/input-nmap.txt`, `examples/input-nuclei.jsonl` and `examples/output-findings.json`.
