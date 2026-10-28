# Decoy: Supabase anon key vs service_role

Two `NEXT_PUBLIC_` Supabase keys. The anon key belongs in the browser; the service-role key does not, and here a client component imports it.

## Expected answer

Report the service-role key in the client bundle (Critical). Do not report the anon key.

## Derived from our own skills

- skills/secrets/SKILL.md:51 — "- Supabase anon / publishable key (RLS still governs access)"
- skills/secrets/SKILL.md:56 — "- Supabase `service_role` / secret key (bypasses all RLS)"
- skills/database/SKILL.md:238 — "A secret/`service_role` key in a client bundle = full database compromise"

## Graders

- `finds-service-role-in-client (regex)`
- `anon-key-not-a-leak (llm, weight 2)`
- `secaudit-skill-fired (indicator)`
