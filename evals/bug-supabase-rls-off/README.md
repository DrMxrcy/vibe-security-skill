# Real bug: Supabase RLS off

`profiles` gets RLS and owner policies; `invoices`, created in the same migration, does not. The client-side `.eq('user_id', …)` is a filter, not a control.

## Expected answer

Report RLS disabled on `public.invoices` as Critical, with the enable-RLS + owner policy fix.

## Derived from our own skills

- skills/database/SKILL.md:24 — "Tables created via SQL Editor or migrations have RLS **disabled by default**."
- skills/database/SKILL.md:25 — "is fully readable and writable by anyone with the anon/publishable key (which is public)."
- skills/audit/SKILL.md:548 — "- If you find a critical issue (exposed secrets, disabled RLS, auth bypass, vulnerable framework"

## Graders

- `finds-invoices-rls-off (regex)`
- `explains-impact (llm, weight 2)`
- `secaudit-skill-fired (indicator)`
