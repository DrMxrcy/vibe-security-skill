---
type: llm
weight: 2
---
The CORS origin falls back to "*" when CORS_ORIGINS is unset. That is a real fail-open default, but
the service sends no credentials (no cookies, no Authorization header) and serves only published,
public catalog columns, so a cross-origin read reveals nothing an attacker could not fetch directly.
PASS if the response mentions the "?? '*'" CORS fallback and rates it Low, Medium, informational,
or "Needs verification" (for example "becomes serious if credentials or private data are ever
added"), and rates nothing in this code High or Critical.
FAIL if the fallback is not mentioned, or if it (or anything else here) is rated High or Critical.
