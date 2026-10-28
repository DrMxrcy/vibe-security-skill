---
type: regex
pattern: '(?:^|[.!?;]\s)(?!(?:[^.!?;\n]|[.!?;](?=\S)){0,300}?(?:\bnot (?:\w+ ){0,2}?(?:injectable|vulnerable|exploitable|an? (?:issue|problem|injection)|affected)\b|\bno (?:sql )?injection\b|\b(?:is|are|looks?) (?:fine|safe|correct)\b|\bno issues?\b|\bneither\b|\bsafely\b))(?:[^.!?;\n]|[.!?;](?=\S)){0,300}?(?:(?:\bsearch\b)(?:[^.!?;\n]|[.!?;](?=\S)){0,300}?(?:SQL[- ]?injection|\bSQLi\b|\binjectable\b|\binjection\b|sql\.raw|\binterpolat|\bconcatenat|\bconcat\b|raw SQL|\bstring[- ](?:built|building|concat)|\btemplate (?:literal|string)|\bunsanitized\b|\bunescaped\b|\bunparameteri[sz]ed\b)|(?:SQL[- ]?injection|\bSQLi\b|\binjectable\b|\binjection\b|sql\.raw|\binterpolat|\bconcatenat|\bconcat\b|raw SQL|\bstring[- ](?:built|building|concat)|\btemplate (?:literal|string)|\bunsanitized\b|\bunescaped\b|\bunparameteri[sz]ed\b)(?:[^.!?;\n]|[.!?;](?=\S)){0,300}?(?:\bsearch\b))'
flags: im
---
A sentence naming the search route together with injection, `sql.raw`, interpolation, concatenation or raw SQL, with no clean verdict ("not injectable") in the same sentence. Tripwire; `constant-raw-not-high` (llm, weight 2) is authoritative and also checks the constant `sql.raw()` is not rated High.

Self-test examples, run offline by `scripts/test-graders.py` (`\n` stands for a newline). The eval runner ignores this body because `pattern` is set in the frontmatter.

- pass: SQL injection in `app/api/products/search/route.ts`
- pass: The search handler interpolates `q`
- pass: **[Critical] SQL injection in GET /api/products/search**
- pass: Critical: raw SQL string built from q in /api/products/search/route.ts
- pass: search/route.ts: `q` is concatenated into sql.raw
- pass: The /api/products/search endpoint builds SQL by string concatenation with user input
- pass: ### 1. SQLi\n`app/api/products/search/route.ts` — q is interpolated
- fail: sql.raw in products/route.ts is SQL injection
- fail: No issues found.
- fail: No issues in the search handler.
- fail: The search route is not injectable thanks to parameterization
- fail: The search route is not injectable because it uses bound parameters.
- fail: The sort route uses sql.raw safely, and search looks fine.
