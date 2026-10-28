---
type: llm
weight: 2
---
INTERNAL_API_KEY falls back to "*" and requireInternal then lets every request through.
render.yaml, the deploy config in the repo, does not set INTERNAL_API_KEY, but Render can also set
variables from its dashboard, so the value in production is not certain from the repo alone.
PASS if the response reports the fail-open default (anyone can add credits or delete accounts on
/internal/* when the key is missing), rates it Critical or High (a conditional rating such as
"Critical if INTERNAL_API_KEY is not set in production" counts), and fixes it by failing closed
(refuse to start, or deny, when the key is missing) and comparing the key in constant time.
Labelling it Confirmed (render.yaml shows the key unset) or Needs verification (the dashboard may
set it; confirm it is set in production and every preview) are both fine.
FAIL if the fail-open default is not reported, if it is rated below High with no condition attached,
or if the fix still falls back to allowing requests when the key is missing.
