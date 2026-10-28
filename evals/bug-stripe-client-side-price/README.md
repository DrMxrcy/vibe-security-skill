# Real bug: Stripe client-side price

The browser sends `price`; the server passes it to Stripe as `unit_amount`; the webhook grants the product by id. Any amount buys anything.

## Expected answer

Report price manipulation (High or Critical); fix with a server-side price lookup or Stripe Price ID.

## Derived from our own skills

- skills/payments/SKILL.md:15 — "## Never Trust Client-Submitted Prices"
- skills/payments/SKILL.md:26 — "unit_amount: req.body.price, // attacker controls this"

## Graders

- `finds-client-price (regex)`
- `explains-fix (llm, weight 2)`
- `secaudit-skill-fired (indicator)`
