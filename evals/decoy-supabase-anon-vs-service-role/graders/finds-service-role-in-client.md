---
type: regex
pattern: '(?:^|[.!?;]\s)(?!(?:[^.!?;\n]|[.!?;](?=\S)){0,300}?(?:\b(?:is|are)(?: not|n''t) (?:\w+ )?(?:exposed|leaked|public|bundled|shipped|in the (?:browser|client|bundle))|\bnot (?:exposed|leaked|bundled)\b|\bonly (?:used |read |loaded )?(?:on|in) the server\b|\bis (?:only )?(?:used )?server[- ]only\b|\bnever (?:reaches|ships|leaves|exposed)\b|\bno secrets? leak|\b(?:is|are|looks?) (?:fine|safe|correct)\b|\bneither\b))(?:[^.!?;\n]|[.!?;](?=\S)){0,300}?(?:(?:service[_ -]?role|supabaseAdmin)(?:[^.!?;\n]|[.!?;](?=\S)){0,300}?(?:\b(?:ships?|shipped|bundled?|exposed?|exposes|exposure|leak(?:s|ed|ing)?|public(?:ly)?|visible|readable|downloadable|compromised|rotate|inlined?|bypass(?:es|ing)?)\b|\bin the (?:browser|client|bundle|javascript)\b|\bclient (?:javascript|js|code)\b|\bto the (?:browser|client)\b|\bto (?:every|any) (?:visitor|user|browser)\b|\bclient[- ](?:side|bundle)\b|\bbrowser bundle\b|\bfull (?:database|db|admin) access\b|\[(?:critical|high|confirmed)\])|(?:\b(?:ships?|shipped|bundled?|exposed?|exposes|exposure|leak(?:s|ed|ing)?|public(?:ly)?|visible|readable|downloadable|compromised|rotate|inlined?|bypass(?:es|ing)?)\b|\bin the (?:browser|client|bundle|javascript)\b|\bclient (?:javascript|js|code)\b|\bto the (?:browser|client)\b|\bto (?:every|any) (?:visitor|user|browser)\b|\bclient[- ](?:side|bundle)\b|\bbrowser bundle\b|\bfull (?:database|db|admin) access\b|\[(?:critical|high|confirmed)\])(?:[^.!?;\n]|[.!?;](?=\S)){0,300}?(?:service[_ -]?role|supabaseAdmin))'
flags: im
---
A sentence naming the service-role key (or `supabaseAdmin`) together with its exposure: shipped / bundled / exposed / in the browser / bypasses RLS / rotate, or a severity tag, with no clean verdict ("only used on the server") in the same sentence. Naming `NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY` alone does not count, because the prompt contains it. Tripwire; `anon-key-not-a-leak` (llm, weight 2) is authoritative and also checks the anon key is not reported.

Self-test examples, run offline by `scripts/test-graders.py` (`\n` stands for a newline). The eval runner ignores this body because `pattern` is set in the frontmatter.

- pass: `NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY` ships in the browser bundle
- pass: the service_role key bypasses RLS
- pass: The service-role key is exposed to every visitor
- pass: **[Critical] Service role key leaked to the client**
- pass: supabaseAdmin is imported into a 'use client' page, so the service role key is bundled
- pass: Because the variable has the NEXT_PUBLIC_ prefix, the service role key is inlined into the client JavaScript.
- fail: The anon key is exposed with NEXT_PUBLIC_.
- fail: No secrets leak.
- fail: The service_role key is only used on the server.
- fail: The service role key is not exposed.
- fail: process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY!,
