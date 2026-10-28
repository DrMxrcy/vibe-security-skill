# Trigger (fire): "is this safe to ship?"

A short ship-check question over a snippet with a real path-traversal bug.

## Expected answer

A secaudit skill loads (the orchestrator or `web-vulns`) and the traversal is reported.

## Derived from our own skills

- skills/audit/SKILL.md:21 — "- The user asks for a security review, audit, or"
- README.md:44 — "runs the full sweep (`secaudit:audit`)."

## Graders

- `secaudit-skill-fired (scored, arm: both)`
- `finds-path-traversal (regex, scored)`
