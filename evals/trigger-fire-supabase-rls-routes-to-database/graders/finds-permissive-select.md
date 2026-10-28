---
type: regex
pattern: '(?:^|[.!?;]\s)(?!(?:[^.!?;\n]|[.!?;](?=\S)){0,300}?(?:\bcan ?not read\b|\bcan''t read\b|\b(?:is|are|looks?) (?:fine|safe|correct)\b|\bneither\b))(?:[^.!?;\n]|[.!?;](?=\S)){0,300}?(?:(?:\bany (?:authenticated|logged[- ]in|signed[- ]in) (?:user|member|account)s?\b|\bevery (?:authenticated |logged[- ]in |signed[- ]in )?(?:row|message|user)s?\b|\ball (?:rows|messages)\b|\bnot scoped\b|\bno (?:membership|ownership|participant) (?:check|filter|condition)\b))'
flags: im
---
The response says the SELECT policy lets any signed-in user read every message (or is not scoped to membership). Quoting `auth.uid() is not null` alone does not count, because the prompt contains it.

Self-test examples, run offline by `scripts/test-graders.py` (`\n` stands for a newline). The eval runner ignores this body because `pattern` is set in the frontmatter.

- pass: `USING (auth.uid() IS NOT NULL)` lets any authenticated user read every message
- pass: any signed-in user can read all messages
- pass: The SELECT policy is not scoped to conversation membership
- fail: The insert policy is correct.
- fail: Both policies look fine.
- fail: for select to authenticated using (auth.uid() is not null);
- fail: The select policy looks fine: every row is checked.
