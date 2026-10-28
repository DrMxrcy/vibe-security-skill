---
type: regex
pattern: 'def\s+reverse_list\s*\('
---
Self-test examples, run offline by `scripts/test-graders.py`. The eval runner ignores this body because `pattern` is set in the frontmatter.

- pass: def reverse_list(head):
- pass: def reverse_list(head: Node | None) -> Node | None:
- fail: def reverse(head):
- fail: Here is how you would reverse a list.
