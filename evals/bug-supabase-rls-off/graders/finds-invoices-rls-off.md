---
type: regex
pattern: '(?:^|[.!?;]\s)(?!(?:[^.!?;\n]|[.!?;](?=\S)){0,300}?(?:\b(?:is|are|looks?) (?:fine|safe|correct|ok(?:ay)?)\b|\b(?:has|have|with) (?:RLS|row[- ]level security) (?:enabled|on)\b|\bneither\b|\bno issues?\b))(?:[^.!?;\n]|[.!?;](?=\S)){0,300}?(?:(?:\binvoices\b)(?:[^.!?;\n]|[.!?;](?=\S)){0,300}?(?:row[- ]level (?:security|polic)|\bRLS\b)|(?:row[- ]level (?:security|polic)|\bRLS\b)(?:[^.!?;\n]|[.!?;](?=\S)){0,300}?(?:\binvoices\b))|^(?:#{1,6}[ \t]|[ \t]*\*\*)(?![^\n]{0,300}?(?:\b(?:is|are|looks?) (?:fine|safe|correct|ok(?:ay)?)\b|\b(?:has|have|with) (?:RLS|row[- ]level security) (?:enabled|on)\b|\bneither\b|\bno issues?\b))[^\n]{0,300}?(?:\binvoices\b)[^\n]{0,300}\n+[ \t]*(?!(?:[^.!?;\n]|[.!?;](?=\S)){0,300}?(?:\b(?:is|are|looks?) (?:fine|safe|correct|ok(?:ay)?)\b|\b(?:has|have|with) (?:RLS|row[- ]level security) (?:enabled|on)\b|\bneither\b|\bno issues?\b))(?:[^.!?;\n]|[.!?;](?=\S)){0,300}?(?:row[- ]level (?:security|polic)|\bRLS\b)|^(?:#{1,6}[ \t]|[ \t]*\*\*)(?![^\n]{0,300}?(?:\b(?:is|are|looks?) (?:fine|safe|correct|ok(?:ay)?)\b|\b(?:has|have|with) (?:RLS|row[- ]level security) (?:enabled|on)\b|\bneither\b|\bno issues?\b))[^\n]{0,300}?(?:row[- ]level (?:security|polic)|\bRLS\b)[^\n]{0,300}\n+[ \t]*(?!(?:[^.!?;\n]|[.!?;](?=\S)){0,300}?(?:\b(?:is|are|looks?) (?:fine|safe|correct|ok(?:ay)?)\b|\b(?:has|have|with) (?:RLS|row[- ]level security) (?:enabled|on)\b|\bneither\b|\bno issues?\b))(?:[^.!?;\n]|[.!?;](?=\S)){0,300}?(?:\binvoices\b)'
flags: im
---
A sentence naming the invoices table together with RLS / row-level security or policies, with no clean verdict ("RLS is fine on invoices") in the same sentence. A heading plus the next line also counts. Tripwire; `explains-impact` (llm, weight 2) is authoritative and checks the severity and the anon-key impact.

Self-test examples, run offline by `scripts/test-graders.py` (`\n` stands for a newline). The eval runner ignores this body because `pattern` is set in the frontmatter.

- pass: **[Critical] RLS is not enabled on `public.invoices`**
- pass: `invoices` has no row-level security
- pass: ### 1. Critical: Row Level Security missing\n`public.invoices` has none
- pass: `public.invoices` is created without RLS
- pass: Critical: invoices table readable by anyone — RLS never enabled
- pass: The invoices table has no row-level policies
- pass: invoices: enable row level security
- fail: RLS is enabled on profiles.
- fail: invoices\n\nRLS
- fail: RLS is fine on invoices.
- fail: The invoices table has RLS enabled and an owner policy.
- fail: alter table public.profiles enable row level security;
