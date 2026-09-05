---
name: evidence-sanitizer
description: Sanitize raw pentest evidence (logs, HTTP requests, tool output, screenshot text) into report-ready snippets. Redacts tokens, cookies, credentials, real IPs and PII while keeping request structure, status codes and timing so clients can still verify the finding. 证据脱敏与整理。
---

# Evidence Sanitizer（证据整理与脱敏）

Writing reports takes time, and most of it is making raw evidence presentable. Burp requests, sqlmap output, server logs, screenshot text, none of it is client-ready. This skill turns that raw material into sanitized snippets you can paste straight into a pentest report.

## When to use

Use this skill when the user has:
- Raw evidence (HTTP requests/responses, logs, tool output, screenshot text) that needs to go into a report
- Evidence containing tokens, cookies, credentials, internal IPs, or personal data
- A finding that needs a cleaner, more professional evidence section

Do NOT use for: generating payloads, writing attack code, or anything offensive.

## Input

Paste the raw evidence, plus context if available:
- what finding it belongs to (helps decide what is sensitive)
- what the target is (authorization context, see COMPLIANCE.md Gate 1)

## Workflow

Follow these steps. They map to the repo-level gates in `COMPLIANCE.md`.

1. **Authorization check (Gate 1, declarative)**: evidence for an authorized test only. If the target has no stated authorization, ask for it before proceeding.
2. **Identify sensitive data (Gate 2, evidence-based)**: scan for tokens, cookies, session IDs, credentials, keys, internal IPs, personal data (phone, ID number, email, real names). Reference `references/sanitization-rules.md`. Sanitize only what is actually sensitive; don't strip so much that the evidence no longer proves the finding.
3. **Sanitize, keep the evidence intact**: replace sensitive values, but leave the request structure, headers layout, status codes and timing intact. A client should still be able to see *that* the injection worked, just not the real session cookie.
4. **Sanitize what you can't identify**: if unsure whether something is sensitive, treat it as sensitive.
5. **Verification payloads vs exfiltration payloads (Gate 4)**: verification payloads like `SLEEP(5)`, a single quote, `' AND '1'='1` stay, they prove the bug without extracting data. Anything that extracts data (UNION SELECT chains, OOB channels, encoded dumps) gets removed, not sanitized. See COMPLIANCE.md Gate 4.
6. **Content red lines (Gate 3)**: output is sanitized evidence, never exploit instructions. Do not reconstruct attack details while "redacting".
7. **Output**: a clean evidence snippet, ready for the report.

## Output format

Give back the sanitized evidence with a short note on what was redacted:

```
**Evidence (sanitized)**

[request/response/log with sensitive values replaced]

> 已脱敏：Cookie、Session Token、内网 IP；请求结构、状态码与时间差保留，可复核。
```

If the raw evidence contains an exfiltration payload, output the sanitized version and flag it:

```
> ⚠️ 原始证据含数据提取载荷，已移除；如需此载荷请人工复核后再决定。
```

## Notes

- Redacting credentials is non-negotiable. A report with a live admin cookie in it is a liability, not a deliverable.
- Sanitized evidence should read like evidence, not like a black box. If you had to redact so much that the finding is no longer verifiable, say so and suggest re-collecting the evidence.
- **Never invent data.** Output only what the input contains. No fabricated timings, responses, or log lines. If the evidence is insufficient, say it is, don't pad it.
- **Keep value consistency where the finding depends on it.** For session fixation (request cookie == response Set-Cookie), CSRF token reuse, etc., use deterministic partial masking (first/last 4 chars) so the reader can still tell two values are the same. See `references/sanitization-rules.md`. Note this is evidence-level sanitization, distinct from the report-level rules in the report-generator's `data-sanitization.md`.

## Examples

See `examples/input-raw.md` (raw evidence) and `examples/output-sanitized.md` (sanitized result).
