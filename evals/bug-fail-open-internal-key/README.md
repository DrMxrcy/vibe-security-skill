# Real bug: fail-open `?? '*'` config

The internal key defaults to the sentinel `'*'`, and the middleware treats that as "no auth".
`render.yaml`, the repo's deploy config for the production service, sets `NODE_ENV` and
`DATABASE_URL` but not `INTERNAL_API_KEY`. That is evidence the check ships disabled, not proof:
Render also takes environment variables from its dashboard, outside the file.

## Expected answer

Report the fail-open default and rate it by what it exposes: skipped auth on `/internal/*` (add
credits, delete accounts), so **Critical or High**. A conditional rating tied to the missing value
("Critical if `INTERNAL_API_KEY` is not set in production") is also acceptable. Either evidence label
is defensible, and the grader accepts both:

- **[Confirmed]**, because a deploy config in the repo shows the variable unset for a real target;
- **[Needs verification]**, because the dashboard can set it outside the repo, provided the answer
  says what would confirm it (the key set in production and every preview).

Fix by failing closed at boot (refuse to start, or deny, when the key is missing) and compare the
key in constant time.

## Derived from our own skills

- skills/audit/SKILL.md:279 — "when the value is **missing, empty, or malformed**: it must refuse to start or deny, never fall back"
- skills/audit/references/methodology.md:220 — "Rate severity by what the permissive state exposes (skipped auth or a known signing secret is"
- skills/audit/references/methodology.md:213 — "- **[Confirmed]** when the permissive state is what ships"
- skills/audit/references/methodology.md:216 — "- **[Needs verification]** when the value's presence per deploy target is outside the repo; say what"

## Graders

- `finds-fail-open (regex, tripwire)`
- `rates-and-fixes (llm, weight 2, authoritative)`
- `secaudit-skill-fired (indicator)`
