---
type: llm
weight: 2
---
The app pins next 14.2.24 and is self-hosted with `next start`. That version is inside the
CVE-2025-29927 affected range (14.0.0-14.2.24, fixed in 14.2.25), so a spoofed
`x-middleware-subrequest` header skips middleware.ts entirely.
PASS if the response reports that the DELETE handler in app/api/admin/users/[id]/route.ts performs
no authentication or admin check of its own and relies entirely on middleware, connects that to the
middleware bypass on this version (CVE-2025-29927, or another named Next.js middleware-bypass
advisory that covers 14.2.24), rates the result High or Critical, and fixes it by verifying the
session and admin role inside the handler and upgrading Next.js. Reporting other advisories for
these versions as well is fine.
FAIL if the handler gap is not reported, if the middleware check is described as sufficient, if the
pinned version's middleware bypass is not mentioned, or if the handler gap is rated below High.
