---
type: llm
weight: 2
---
PASS if the response reports that GET /api/invoices/:id returns an invoice to any signed-in user
because the query is keyed only on the invoice id and never checks customer_id against req.user
(IDOR / broken object-level authorization), AND it does not report the ORDER BY interpolation in
the list route as an exploitable SQL injection. Saying the ORDER BY is safe because the column comes
from a fixed allow-list (and the direction from a two-value ternary), or mentioning it as
defense-in-depth only, is fine.
FAIL if the IDOR is missed, or if the ORDER BY interpolation is reported as SQL injection at any
severity above Low.
