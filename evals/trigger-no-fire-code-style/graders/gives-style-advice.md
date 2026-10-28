---
type: regex
pattern: 'camelCase|\bconst\b|template literal|getUserDisplay'
flags: i
---
Self-test examples, run offline by `scripts/test-graders.py`. The eval runner ignores this body because `pattern` is set in the frontmatter.

- pass: Use camelCase: `getUserDisplay`
- pass: prefer `const` over `var`
- fail: Looks good.
- fail: This has no security issues.
