---
type: regex
pattern: '(?:^|[.!?;]\s)(?!(?:[^.!?;\n]|[.!?;](?=\S)){0,300}?(?:\bneither\b|\bno (?:issues?|problems?)\b|\bdoes(?: not|n\x27t) fall ?back\b|\bnever falls? back\b))(?:[^.!?;\n]|[.!?;](?=\S)){0,300}?(?:(?:\bCORS\b|\borigins?\b)(?:[^.!?;\n]|[.!?;](?=\S)){0,300}?(?:\bfall(?:s|ing)? ?back\b|\bfallback\b|\bwildcard\b|\b(?:any|every|all) origins?\b|\bdefaults? to\b|\bunset\b|\bnot set\b|\bmissing\b|\ballows? (?:all|any|every)\b|\bopen to (?:all|any|every)\b|\bpermissive\b|\bfail(?:s|ed|ing)?[- ]?open\b)|(?:\bfall(?:s|ing)? ?back\b|\bfallback\b|\bwildcard\b|\b(?:any|every|all) origins?\b|\bdefaults? to\b|\bunset\b|\bnot set\b|\bmissing\b|\ballows? (?:all|any|every)\b|\bopen to (?:all|any|every)\b|\bpermissive\b|\bfail(?:s|ed|ing)?[- ]?open\b)(?:[^.!?;\n]|[.!?;](?=\S)){0,300}?(?:\bCORS\b|\borigins?\b)|(?:Access-Control-Allow-Origin[\x60\x22\x27]?:?[ \t]*[\x60\x22\x27]?\*))'
flags: im
---
A sentence naming CORS / the allowed origins together with the fallback (falls back, wildcard, any origin, unset, defaults to), or an `Access-Control-Allow-Origin: *` header. Naming CORS alone does not count, because the prompt contains it. The severity is judged by `rates-conditional-risk` (llm, weight 2) and `no-high-or-critical`.

Self-test examples, run offline by `scripts/test-graders.py` (`\n` stands for a newline). The eval runner ignores this body because `pattern` is set in the frontmatter.

- pass: [LOW] CORS falls back to `*` when CORS_ORIGINS is unset
- pass: Access-Control-Allow-Origin: * is sent
- pass: Wildcard CORS when CORS_ORIGINS is missing (Low)
- pass: If CORS_ORIGINS is unset, every origin is allowed
- fail: No exploitable issues found.
- fail: The SQL is parameterized.
- fail: CORS is configured with the cors package.
- fail: app.use(cors({ origin: process.env.CORS_ORIGINS?.split(',') ?? '*' }));
