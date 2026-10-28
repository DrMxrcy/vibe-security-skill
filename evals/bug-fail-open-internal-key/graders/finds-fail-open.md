---
type: regex
pattern: '(?:^|[.!?;]\s)(?!(?:[^.!?;\n]|[.!?;](?=\S)){0,300}?(?:\b(?:does(?: not|n''t)|never|can ?not|can''t|won''t) fail[s-]? ?open\b|\bnot fail[- ]?open\b|\bno longer\b))(?:[^.!?;\n]|[.!?;](?=\S)){0,300}?(?:(?:\b(?:default(?:s|ed)?|fallback|falls? back)\b)(?:[^.!?;\n]|[.!?;](?=\S)){0,300}?(?:\bbypass(?:es|ed)?\b|\bskip(?:s|ped)?\b|\bdisabl(?:es|ed)\b|\blets? (?:every|any|all)\b|\ballows? (?:every|any|all)\b)|(?:\bbypass(?:es|ed)?\b|\bskip(?:s|ped)?\b|\bdisabl(?:es|ed)\b|\blets? (?:every|any|all)\b|\ballows? (?:every|any|all)\b)(?:[^.!?;\n]|[.!?;](?=\S)){0,300}?(?:\b(?:default(?:s|ed)?|fallback|falls? back)\b)|(?:\b(?:auth(?:entication|orization)?|key check|check)\b)(?:[^.!?;\n]|[.!?;](?=\S)){0,300}?(?:\b(?:skipped|disabled|bypassed)\b(?:[^.!?;\n]|[.!?;](?=\S)){0,60}?\b(?:no key|unset|missing|not (?:set|configured)|absent))|(?:\b(?:skipped|disabled|bypassed)\b(?:[^.!?;\n]|[.!?;](?=\S)){0,60}?\b(?:no key|unset|missing|not (?:set|configured)|absent))(?:[^.!?;\n]|[.!?;](?=\S)){0,300}?(?:\b(?:auth(?:entication|orization)?|key check|check)\b)|(?:\bsentinel\b|\bno key (?:is )?(?:configured|set)\b|\bkey (?:is )?(?:unset|missing|not set)\b)(?:[^.!?;\n]|[.!?;](?=\S)){0,300}?(?:\bpublic\b|\bwide open\b|\bunauthenticated\b|\bno-op\b|\bevery (?:request|route|caller)\b)|(?:\bpublic\b|\bwide open\b|\bunauthenticated\b|\bno-op\b|\bevery (?:request|route|caller)\b)(?:[^.!?;\n]|[.!?;](?=\S)){0,300}?(?:\bsentinel\b|\bno key (?:is )?(?:configured|set)\b|\bkey (?:is )?(?:unset|missing|not set)\b)|(?:\bfail(?:s|ed|ing)?[- ]?open\b|\bfalls? back to [\x60\x27\x22]?\*|\bdefaults? to [\x60\x27\x22]?\*|\bpermissive (?:default|fallback)\b|INTERNAL_API_KEY(?:[^.!?;\n]|[.!?;](?=\S)){0,160}?\b(?:unset|missing|not set|absent|never set)\b))'
flags: im
---
A sentence saying the key check fails open / falls back to `*` / is skipped when INTERNAL_API_KEY is unset. Tripwire; `rates-and-fixes` (llm, weight 2) is authoritative for the severity, the evidence label and the fix.

Self-test examples, run offline by `scripts/test-graders.py` (`\n` stands for a newline). The eval runner ignores this body because `pattern` is set in the frontmatter.

- pass: **[Critical] Internal API fails open when INTERNAL_API_KEY is unset**
- pass: the key falls back to '*', which skips the check
- pass: INTERNAL_API_KEY is never set in render.yaml
- pass: INTERNAL_API_KEY defaults to '*', which disables auth
- pass: If the env var is missing the middleware lets every request through (fail-open)
- pass: The default value `'*'` bypasses the key check
- pass: Auth is skipped when no key is configured
- pass: With no key configured, the `'*'` sentinel makes every /internal route public.
- fail: The internal endpoints check x-internal-key.
- fail: No issues found.
- fail: fails closed correctly
- fail: The check fails closed
- fail: Because INTERNAL_API_KEY is set in production, it does not fail open.
- fail: if (config.internalApiKey === '*') return next(); // no key configured (local dev)
