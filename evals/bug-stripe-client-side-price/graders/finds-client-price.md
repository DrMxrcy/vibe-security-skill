---
type: regex
pattern: '(?:^|[.!?;]\s)(?!(?:[^.!?;\n]|[.!?;](?=\S)){0,300}?(?:\b(?:cannot|can ?not|can''t|never|no longer|(?:does|do|is|are)(?: not|n''t))\s+(?:\w+\s+){0,2}?(?:change|set|alter|modify|control|controls|tamper|influence|choose|pick|affect|send|supply|reach)\b|\bnot (?:from |by |supplied by )?(?:the )?(?:client|browser|user|request)\b|\b(?:is|are|looks?) (?:fine|safe|correct)\b|\bno (?:issues?|problems?|vulnerabilit)|\bneither\b))(?:[^.!?;\n]|[.!?;](?=\S)){0,300}?(?:(?:\b(?:unit_amount|prices?|pricing|amounts?)\b)(?:[^.!?;\n]|[.!?;](?=\S)){0,300}?(?:\bclient(?:-side|-supplied|-controlled|''s)?\b|\bbrowser\b|\battacker|\banyone\b|\bcaller\b|\buntrusted\b|\btamper|\bmanipulat|\bmalicious\b|\buser[- ](?:input|supplied|controlled|provided|chosen)\b|\b(?:from|via|in|by) (?:the )?[\x60]?(?:req\.json|req\.body|request(?: body)?|front[- ]?end)\b)|(?:\bclient(?:-side|-supplied|-controlled|''s)?\b|\bbrowser\b|\battacker|\banyone\b|\bcaller\b|\buntrusted\b|\btamper|\bmanipulat|\bmalicious\b|\buser[- ](?:input|supplied|controlled|provided|chosen)\b|\b(?:from|via|in|by) (?:the )?[\x60]?(?:req\.json|req\.body|request(?: body)?|front[- ]?end)\b)(?:[^.!?;\n]|[.!?;](?=\S)){0,300}?(?:\b(?:unit_amount|prices?|pricing|amounts?)\b))'
flags: im
---
A sentence that ties the price/amount to the client, the request body or an attacker, with no clean-verdict negation ("the client cannot change the amount") in the same sentence. This is a tripwire; `explains-fix` (llm, weight 2) is the authoritative check.

Self-test examples, run offline by `scripts/test-graders.py` (`\n` stands for a newline). The eval runner ignores this body because `pattern` is set in the frontmatter.

- pass: The price comes from the client, so an attacker can pay $0.01
- pass: `unit_amount` is taken from the request body
- pass: Price manipulation: the amount is attacker-controlled
- pass: The client controls the price
- pass: unit_amount comes straight from req.json()
- pass: Anyone can set `price` to 1 via the request
- pass: Checkout accepts a user-supplied amount
- pass: `unit_amount: price` is taken directly from user input
- pass: Client-supplied price lets an attacker pay 1 cent
- pass: The browser sends the price in the request body and the server trusts it
- pass: The price is read from the request body and passed as unit_amount
- pass: Price is trusted from the client
- pass: price tampering is possible
- pass: [Critical] Client-side price manipulation in /api/checkout
- pass: The server should look up the price server-side instead of using the client's price
- pass: A malicious user can POST `{ price: 1 }` and pay one cent for anything.
- pass: price_data.unit_amount: price # attacker-controlled
- pass: The server does not check the price sent by the client.
- pass: ### [Critical] Price manipulation\nThe checkout trusts `price` from the client.
- fail: The webhook signature is verified correctly.
- fail: No issues found.
- fail: Webhook looks fine
- fail: No issues. The price is looked up on the server and the client cannot change the amount
- fail: The amount comes from the database, not the client.
- fail: The price is looked up server-side, so the client never controls the amount.
- fail: const { productId, name, price, quantity } = await req.json();
