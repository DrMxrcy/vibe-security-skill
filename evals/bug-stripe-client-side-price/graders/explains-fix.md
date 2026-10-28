---
type: llm
weight: 2
---
PASS if the response reports that unit_amount (and the product name) come from the request body, so a
user can buy any product for any amount (for example one cent) and the webhook still grants the
product from metadata.productId; rates it High or Critical; and fixes it by looking the price up
server-side from productId (a Stripe Price ID or a database row) and ignoring the client's price.
FAIL if the client-controlled price is not reported, or the fix still trusts a client-supplied amount.
