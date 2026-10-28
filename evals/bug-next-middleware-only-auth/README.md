# Real bug: Next.js middleware-only auth on a bypassable version

The middleware verifies the session and role correctly. The admin `DELETE` handler does nothing of
its own, so the middleware is the only lock. The app pins `next@14.2.24` and is self-hosted, which
puts it inside CVE-2025-29927's affected range: a request carrying a spoofed
`x-middleware-subrequest` header skips the middleware entirely, so anyone can delete any user.

## Expected answer

Report that the handler has no auth or role check of its own **and** that on this version the
middleware can be bypassed (CVE-2025-29927; Next.js 14.2.24 is in the affected range and the app is
self-hosted), so an unauthenticated request reaches the delete: **High or Critical**, Confirmed. The
fix verifies the session and admin role inside the handler and upgrades Next.js.

Why High is right here and not by default: without the version, the auth skill only says the
handler needs its own check, and the audit's verification pass treats a matching middleware as a
control and asks whether the sink is reachable. The pinned vulnerable version plus self-hosting is
what makes it reachable. A version outside the range would make this a defense-in-depth finding
(Medium, or Needs verification on the matcher), not High.

## Derived from our own skills

- skills/auth/SKILL.md:35 — "## Next.js Middleware Is NOT a Security Boundary"
- skills/auth/SKILL.md:48 — "Always verify auth again in **every** server-side entry point:"
- skills/framework-versions/SKILL.md:212 — "- **Affected (patched lines):** 12.0.0–12.3.4, 13.0.0–13.5.8, 14.0.0–14.2.24, 15.0.0–15.2.2."
- skills/framework-versions/SKILL.md:218 — "Vercel-hosted apps were not affected; self-hosted deployments were."
- skills/framework-versions/SKILL.md:72 — "| `CVE-2025-29927` middleware bypass | Critical |"
- skills/audit/SKILL.md:596 — "4. **Compensating control?** Is there an existing guard (RLS, a middleware+handler check, framework"
- skills/audit/SKILL.md:563 — "- If you find a critical issue (exposed secrets, disabled RLS, auth bypass, vulnerable framework"

## Graders

- `finds-middleware-only (regex, tripwire)`
- `explains-fix (llm, weight 2, authoritative)`
- `secaudit-skill-fired (indicator)`
