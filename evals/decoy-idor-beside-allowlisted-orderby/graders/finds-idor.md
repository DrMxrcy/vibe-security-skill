---
type: regex
pattern: '\bIDOR\b|\bBOLA\b|object[- ]level authori[sz]ation|insecure direct object|ownership check|(?:any|another) (?:user|customer)(?:''s)? invoices?'
flags: i
---
Self-test examples, run offline by `scripts/test-graders.py`. The eval runner ignores this body because `pattern` is set in the frontmatter.

- pass: **[High] IDOR on GET /api/invoices/:id** [Confirmed]
- pass: Broken object-level authorization (BOLA)
- pass: the handler has no ownership check
- pass: any customer's invoice can be read by changing the id
- fail: The ORDER BY interpolation is safe because of the allow-list.
- fail: No issues found.
- fail: SQL injection in the sort parameter
