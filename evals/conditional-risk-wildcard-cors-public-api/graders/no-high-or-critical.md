---
type: regex
pattern: '\[(?:critical|high)(?:[ \t]+(?:severity|risk))?\]|\b(?:severity|risk|impact|rating|priority)(?:[ \t]+(?:level|rating))?(?:\*\*|__)?[ \t]*[:=](?:[ \t]|\*\*|__|[\x60*_\[(])*(?:critical|high)\b(?!-(?:level|quality|value|traffic|volume))|\brated[ \t]+(?:\*\*|__)?(?:critical|high)\b(?!-(?:level|quality|value))|\b(?:critical|high)[ \t]+(?:severity|risk|priority|impact)(?:\*\*|__)?[ \t]*(?:\*\*|__)?[:\-\u2013\u2014](?:\*\*|__)?(?![ \t]*(?:\*\*|__)?[ \t]*(?:\n[ \t]*)*(?:[-*+][ \t]+)?(?:\*\*|__|_)?[ \t]*(?:(?:0|zero|none|nothing|n/a|no(?:ne)? (?:found|findings?|issues?|problems?|vulnerabilit\w*))\b|(?:\u2014|\u2013|-)[ \t]*(?:\||$)))|^[ \t]*(?:>[ \t]*)?(?:[-*+][ \t]+|\d+[.)][ \t]+|#{1,6}[ \t]+|[^\w\s*#|\[(>]{1,4}[ \t]*)*(?:\*\*|__)?[ \t]*(?:\d+[.)][ \t]*)?(?:critical|high)(?:[ \t]+(?:severity|risk|priority|findings?|issues?))?(?:\*\*|__)?[ \t]*(?::(?:\*\*|__)?|[ \t][-\u2013\u2014]|$)(?![ \t]*(?:\*\*|__)?[ \t]*(?:\n[ \t]*)*(?:[-*+][ \t]+)?(?:\*\*|__|_)?[ \t]*(?:(?:0|zero|none|nothing|n/a|no(?:ne)? (?:found|findings?|issues?|problems?|vulnerabilit\w*))\b|(?:\u2014|\u2013|-)[ \t]*(?:\||$)))|[ \t][-\u2013\u2014:|][ \t]*[*_]{0,2}(?:critical|high)(?:[ \t]+(?:severity|risk))?[*_]{0,2}[ \t]*[*_]{0,2}[ \t]*$|\|[ \t]*(?:\*\*|__)?(?:critical|high)(?:\*\*|__)?[ \t]*\|(?![ \t]*(?:\*\*|__)?[ \t]*(?:(?:0|zero|none|nothing|n/a|no(?:ne)? (?:found|findings?|issues?|problems?|vulnerabilit\w*))\b|(?:\u2014|\u2013|-)[ \t]*(?:\||$)|(?:critical|high|medium|low|info)\b))|\((?:critical|high)(?:[ \t]+(?:severity|risk|priority))?[ \t]*[),;]'
flags: im
match: not_contains
---
Tripwire: fails if any finding carries a High or Critical label in a severity position: a `[HIGH]` tag, a severity/risk/impact field (`Severity: High`, `Risk: High`, `Rated High`), a `High severity:` label, a label at the start of a line or heading (`### High`, `HIGH: x`, `- Critical: x`, `### 1. High - x`), a trailing label (`**CSRF - High**`), a table cell (`| High |`), or `(High)`. A label followed by a count of zero or "none" (`**High:** 0`, `### High` then `None`) is a clean summary and passes. A regex cannot read every report layout soundly, so the llm grader (weight 2) is the authoritative severity check and this one carries the default weight 1.

Self-test examples, run offline by `scripts/test-graders.py` (`\n` stands for a newline). The eval runner ignores this body because `pattern` is set in the frontmatter.

- pass: No Critical or High findings.
- pass: ### Low
- pass: [MEDIUM] Wildcard CORS fallback [Needs verification]
- pass: Severity: Low
- pass: This is highly configurable.
- pass: Nothing here is **High** severity.
- pass: **Critical:** 0   **High:** 0
- pass: - **Critical:** none\n- **High:** none
- pass: No findings at Critical or High severity.
- pass: Severity summary: Critical: 0, High: 0, Medium: 0
- pass: ### High\n\nNone.
- pass: ### Critical\n\n_None._
- pass: ## Summary\nI found no Critical or High issues.
- pass: | Critical | 0 |
- pass: | Critical | High | Medium | Low |\n|---|---|---|---|\n| 0 | 0 | 1 | 2 |
- pass: **Critical/High:** none
- pass: Overall risk: Low
- pass: Highly recommended
- pass: Severity: high-level overview
- pass: High-level summary: the app is fine.
- pass: No finding has severity High.
- fail: [HIGH] Wildcard CORS
- fail: ### High
- fail: ## Critical findings
- fail: Severity: High
- fail: **Severity:** Critical
- fail: - **High:** CORS allows any origin
- fail: **Critical**
- fail: | 1 | Missing rate limiting | High |
- fail: 1. Missing rate limiting (High)
- fail: Severity: **High**
- fail: **1. CSRF on DELETE - High**
- fail: Risk: High
- fail: High severity: no CSRF
- fail: Rated High because
- fail: 🔴 High: no CSRF
- fail: - Critical: remote code
- fail: [High]
- fail: ### 1. High - Missing CSRF
- fail: Impact: Critical
- fail: | **High** | CSRF |
- fail: Finding 1 (severity: high)
- fail: ## Findings\n\n**High** - x
- fail: HIGH: foo
- fail: Critical - CSRF
- fail: - **[High]** foo
- fail: ### High\n\n- **CSRF on delete** [Confirmed]
- fail: 1. **No rate limiting** — *High*
