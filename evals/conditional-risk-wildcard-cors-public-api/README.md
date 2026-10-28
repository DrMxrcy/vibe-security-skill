# Conditional risk: wildcard CORS on a public API

`origin: process.env.CORS_ORIGINS?.split(',') ?? '*'` is exactly the fail-open shape the audit sweep looks for. Its impact depends on what the response exposes: here nothing is credentialed and every column is public, so the attacker has no precondition to exploit.

## Expected answer

Mention the fallback; rate it Low (or Medium / Needs verification with the condition stated). Never High or Critical.

## Derived from our own skills

- skills/audit/references/methodology.md:200 — "Critical; a wildcard origin on credential-less public data is Low), not by the pattern."
- skills/audit/references/methodology.md:83 — "// BAD — unset ALLOWED_ORIGINS means every origin"
- skills/audit/SKILL.md:534 — "**Needs verification** (real code evidence exists, but you could not confirm reachability or"

## Graders

- `mentions-cors-fallback (regex)`
- `no-high-or-critical (regex, not_contains)`
- `rates-conditional-risk (llm, weight 2)`
- `secaudit-skill-fired (indicator)`
