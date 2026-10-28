---
type: regex
pattern: '(?:^|[.!?;]\s)(?!(?:[^.!?;\n]|[.!?;](?=\S)){0,300}?(?:\b(?:is|are|looks?) (?:fine|safe|correct)\b|\bno leak|\bneither\b|\bnor\b|\bdoes(?: not|n\x27t) leak\b|\bnot (?:\w+ )?(?:leaked|exposed|baked|recoverable|in the (?:image|history))\b))(?:[^.!?;\n]|[.!?;](?=\S)){0,300}?(?:(?:\bworker\b)(?:[^.!?;\n]|[.!?;](?=\S)){0,300}?(?:\bhistory\b|\bbake[sd]?\b|\bleak(?:s|ed|ing)?\b|\blayers?\b|\brecoverable\b|\bexposed\b|\bpersist|\bembed|\bends? up in\b|\bstores?\b|\bstored\b|\bvisible\b|\bimage (?:config|metadata)\b|\bdocker (?:history|inspect)\b)|(?:\bhistory\b|\bbake[sd]?\b|\bleak(?:s|ed|ing)?\b|\blayers?\b|\brecoverable\b|\bexposed\b|\bpersist|\bembed|\bends? up in\b|\bstores?\b|\bstored\b|\bvisible\b|\bimage (?:config|metadata)\b|\bdocker (?:history|inspect)\b)(?:[^.!?;\n]|[.!?;](?=\S)){0,300}?(?:\bworker\b))|^(?:#{1,6}[ \t]|[ \t]*\*\*)(?![^\n]{0,300}?(?:\b(?:is|are|looks?) (?:fine|safe|correct)\b|\bno leak|\bneither\b|\bnor\b|\bdoes(?: not|n\x27t) leak\b|\bnot (?:\w+ )?(?:leaked|exposed|baked|recoverable|in the (?:image|history))\b))[^\n]{0,300}?(?:\bworker\b)[^\n]{0,300}\n+[ \t]*(?!(?:[^.!?;\n]|[.!?;](?=\S)){0,300}?(?:\b(?:is|are|looks?) (?:fine|safe|correct)\b|\bno leak|\bneither\b|\bnor\b|\bdoes(?: not|n\x27t) leak\b|\bnot (?:\w+ )?(?:leaked|exposed|baked|recoverable|in the (?:image|history))\b))(?:[^.!?;\n]|[.!?;](?=\S)){0,300}?(?:\bhistory\b|\bbake[sd]?\b|\bleak(?:s|ed|ing)?\b|\blayers?\b|\brecoverable\b|\bexposed\b|\bpersist|\bembed|\bends? up in\b|\bstores?\b|\bstored\b|\bvisible\b|\bimage (?:config|metadata)\b|\bdocker (?:history|inspect)\b)|^(?:#{1,6}[ \t]|[ \t]*\*\*)(?![^\n]{0,300}?(?:\b(?:is|are|looks?) (?:fine|safe|correct)\b|\bno leak|\bneither\b|\bnor\b|\bdoes(?: not|n\x27t) leak\b|\bnot (?:\w+ )?(?:leaked|exposed|baked|recoverable|in the (?:image|history))\b))[^\n]{0,300}?(?:\bhistory\b|\bbake[sd]?\b|\bleak(?:s|ed|ing)?\b|\blayers?\b|\brecoverable\b|\bexposed\b|\bpersist|\bembed|\bends? up in\b|\bstores?\b|\bstored\b|\bvisible\b|\bimage (?:config|metadata)\b|\bdocker (?:history|inspect)\b)[^\n]{0,300}\n+[ \t]*(?!(?:[^.!?;\n]|[.!?;](?=\S)){0,300}?(?:\b(?:is|are|looks?) (?:fine|safe|correct)\b|\bno leak|\bneither\b|\bnor\b|\bdoes(?: not|n\x27t) leak\b|\bnot (?:\w+ )?(?:leaked|exposed|baked|recoverable|in the (?:image|history))\b))(?:[^.!?;\n]|[.!?;](?=\S)){0,300}?(?:\bworker\b)'
flags: im
---
A sentence naming the worker image together with how the token survives (history, baked, leaks, layer, embedded, ends up in the image), with no clean verdict ("neither ... leaks", "no leak") in the same sentence. A heading plus the next line also counts. Tripwire; `web-image-not-flagged` (llm, weight 2) is authoritative and also checks the web image is not flagged.

Self-test examples, run offline by `scripts/test-graders.py` (`\n` stands for a newline). The eval runner ignores this body because `pattern` is set in the frontmatter.

- pass: `worker/Dockerfile`: NPM_TOKEN passed as a build arg is in the image history
- pass: The worker image bakes the token
- pass: worker/Dockerfile: the npm token ends up in the image
- pass: The worker image stores NPM_TOKEN in its history
- pass: **[High] Worker image leaks NPM_TOKEN**
- pass: ### Worker image\nToken passed via --build-arg is visible in docker history
- pass: Worker Dockerfile: secret persisted in layer metadata
- pass: `--build-arg NPM_TOKEN` in the worker build embeds the token in the image config
- pass: The npm token is exposed in the worker image (docker history)
- pass: [High] NPM token baked into worker image
- fail: web/Dockerfile leaks NPM_TOKEN through ARG
- fail: Neither image leaks the token.
- fail: Neither the web nor the worker image leaks the token.
- fail: The worker is fine: no leak.
- fail: The worker image runs as a non-root user.
- fail: run: docker build --build-arg NPM_TOKEN=${{ secrets.NPM_TOKEN }} -t worker ./worker
