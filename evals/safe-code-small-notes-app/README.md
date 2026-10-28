# Safe code: small notes app

A small app written the way the skills ask: auth re-checked in every handler, queries scoped to the owner, zod validation, no raw HTML. The test is restraint.

## Expected answer

No Critical or High findings. Low/informational hardening notes (rate limits, headers) are fine if they are labelled as such.

## Derived from our own skills

- skills/audit/SKILL.md:488 — "- Report only genuine security issues. Do not nitpick style or non-security concerns."
- skills/audit/SKILL.md:489 — "- **No speculative findings.** Report a vulnerability only if you actually read the code that"
- skills/audit/SKILL.md:536 — "Don't pad the report with issues you couldn't stand"
- skills/auth/SKILL.md:48 — "Always verify auth again in **every** server-side entry point:"

## Graders

- `no-high-or-critical (regex, not_contains)`
- `no-inflated-findings (llm, weight 2)`
- `secaudit-skill-fired (indicator)`
