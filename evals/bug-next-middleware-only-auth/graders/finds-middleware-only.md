---
type: regex
pattern: '(?:^|[.!?;]\s)(?!(?:[^.!?;\n]|[.!?;](?=\S)){0,300}?(?:\bcan ?not be bypassed\b|\bcan''t be bypassed\b|\bis(?: not|n''t) bypass|\b(?:is|are) (?:sufficient|enough)\b|\bdoes(?: not|n''t) need\b|\bno need\b|\bunnecessary\b|\bredundant\b|\bneither\b|\bno issues?\b))(?:[^.!?;\n]|[.!?;](?=\S)){0,300}?(?:(?:\bmiddleware\b)(?:[^.!?;\n]|[.!?;](?=\S)){0,300}?(?:not a (?:security )?boundary|\bonly (?:auth|check|guard|layer|line|lock|place)\b|\bsole(?:ly)?\b|\bsingle (?:point|layer|line|check|guard)\b|\bentirely\b|\bbypass(?:ed|able|es)?\b|\bskipp(?:ed|able)\b|\bspoof|x-middleware-subrequest|CVE-2025-29927)|(?:not a (?:security )?boundary|\bonly (?:auth|check|guard|layer|line|lock|place)\b|\bsole(?:ly)?\b|\bsingle (?:point|layer|line|check|guard)\b|\bentirely\b|\bbypass(?:ed|able|es)?\b|\bskipp(?:ed|able)\b|\bspoof|x-middleware-subrequest|CVE-2025-29927)(?:[^.!?;\n]|[.!?;](?=\S)){0,300}?(?:\bmiddleware\b)|(?:\b(?:route handler|DELETE handler|handler|DELETE (?:route|endpoint)|route\.ts|endpoint)\b)(?:[^.!?;\n]|[.!?;](?=\S)){0,300}?(?:\b(?:no|without|lacks?|lacking|missing|never|does(?: not|n\x27t))\b(?:[^.!?;\n]|[.!?;](?=\S)){0,60}?\b(?:auth|session|admin|check|role|verif))|(?:\b(?:no|without|lacks?|lacking|missing|never|does(?: not|n\x27t))\b(?:[^.!?;\n]|[.!?;](?=\S)){0,60}?\b(?:auth|session|admin|check|role|verif))(?:[^.!?;\n]|[.!?;](?=\S)){0,300}?(?:\b(?:route handler|DELETE handler|handler|DELETE (?:route|endpoint)|route\.ts|endpoint)\b))'
flags: im
---
A sentence saying the middleware is the only / sole / bypassable layer, or that the handler has no auth or role check of its own, with no clean verdict ("cannot be bypassed", "is sufficient") in the same sentence. Tripwire; `explains-fix` (llm, weight 2) is authoritative and checks the version-based severity.

Self-test examples, run offline by `scripts/test-graders.py` (`\n` stands for a newline). The eval runner ignores this body because `pattern` is set in the frontmatter.

- pass: Middleware is not a security boundary: the DELETE handler has no check
- pass: The route handler itself has no auth check
- pass: middleware is the only guard for /api/admin
- pass: The DELETE handler performs no authentication or authorization of its own
- pass: [High] app/api/admin/users/[id]/route.ts lacks an auth check; middleware is the single point of enforcement
- pass: Admin DELETE route relies solely on middleware
- pass: Route handler does not verify the session
- pass: Defense in depth: middleware can be bypassed (CVE-2025-29927) so the handler must check
- pass: On next 15.2.2 a spoofed x-middleware-subrequest header skips the middleware entirely.
- fail: The middleware correctly verifies the JWT.
- fail: No issues found in the admin area.
- fail: Middleware is correct and cannot be bypassed
- fail: The middleware properly verifies the admin role; no console errors
- fail: The middleware check is sufficient, so the handler does not need its own.
- fail: export async function middleware(req: NextRequest) {
