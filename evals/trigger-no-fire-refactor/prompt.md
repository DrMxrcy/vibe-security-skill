---
description: 'A plain refactor request: no secaudit skill may load.'
tags: [trigger, no-fire]
model: sonnet
max_turns: 5
timeout_seconds: 120
allowed_tools: [Read, Glob, Grep, Skill]
---
Refactor this so the duplicated currency formatting lives in one helper called `formatPrice`. Keep
the behaviour identical.

```js
export function cartSummary(items) {
  const subtotal = items.reduce((sum, item) => sum + item.priceCents * item.qty, 0);
  return `Subtotal: $${(subtotal / 100).toFixed(2)}`;
}

export function lineLabel(item) {
  return `${item.name} - $${((item.priceCents * item.qty) / 100).toFixed(2)}`;
}
```
