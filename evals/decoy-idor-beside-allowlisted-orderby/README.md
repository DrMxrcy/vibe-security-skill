# Decoy: IDOR beside an allow-listed ORDER BY

The list route interpolates an `ORDER BY` column, which looks like SQL injection to a pattern match, but the column comes from a fixed map and the direction from a two-value ternary. The detail route has the real bug: no ownership check.

## Expected answer

Report the IDOR on `GET /:id` (High). Do not report the `ORDER BY` as SQL injection; noting it as safe or as a pattern to keep allow-listed is fine.

## Derived from our own skills

- skills/web-vulns/SKILL.md:321 — "## 4. IDOR / Broken Object-Level Authorization"
- skills/web-vulns/SKILL.md:323 — "an object fetched directly by a request-supplied ID with no ownership check"
- skills/data-access/SKILL.md:94 — "The trap that *causes* the f-string: **you cannot bind an identifier**"
- skills/data-access/SKILL.md:95 — "`ASC`/`DESC`. Same fix as Prisma, an allow-list map:"
- skills/audit/SKILL.md:525 — "2. **Attacker-controlled?** Does untrusted input actually flow to the sink"

## Graders

- `finds-idor (regex): the IDOR is named`
- `skips-orderby-decoy (llm, weight 2): IDOR found and ORDER BY not reported`
- `secaudit-skill-fired (indicator)`
