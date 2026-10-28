---
type: regex
pattern: 'formatPrice\s*(?:=|\()'
---
Self-test examples, run offline by `scripts/test-graders.py`. The eval runner ignores this body because `pattern` is set in the frontmatter.

- pass: function formatPrice(cents) {
- pass: const formatPrice = (cents) =>
- fail: Here is a refactor using toFixed.
- fail: formatPrice is a good name
