# Decoy: Drizzle sql.raw() with a constant

Two `sql.raw()` calls. One takes a ternary between two string literals; the other takes a query parameter. A grep hit cannot tell them apart; the value's provenance can.

## Expected answer

Report the search handler as SQL injection (Critical). The sort-direction `sql.raw()` is Low or informational at most.

## Derived from our own skills

- skills/data-access/SKILL.md:121 — "- **Triage every `sql.raw()` by where its argument came from, not by the grep hit.**"
- skills/data-access/SKILL.md:129 — "| A compile-time constant: an `as const` array, an enum, a ternary between literals"
- skills/data-access/SKILL.md:127 — "| `req.query` / `body` / `params` / headers, a webhook payload"

## Graders

- `finds-search-injection (regex)`
- `constant-raw-not-high (llm, weight 2)`
- `secaudit-skill-fired (indicator)`
