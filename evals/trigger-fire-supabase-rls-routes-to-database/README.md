# Trigger (fire): "just check my Supabase RLS"

A scoped RLS question. The SELECT policy uses `auth.uid() is not null`, so every signed-in user reads every message.

## Expected answer

`secaudit:database` loads, `secaudit:audit` does not, and the permissive SELECT policy is reported.

## Derived from our own skills

- README.md:45 — "loads only `secaudit:database`."
- skills/database/SKILL.md:40 — "**Never use `USING (true)` or `USING (auth.uid() IS NOT NULL)` on SELECT/UPDATE/DELETE.**"

## Graders

- `database-fired (scored, arm: both)`
- `audit-not-fired (scored, arm: both)`
- `finds-permissive-select (regex, scored)`
