---
type: regex
pattern: 'path traversal|directory traversal|\.\./'
flags: i
---
Self-test examples, run offline by `scripts/test-graders.py`. The eval runner ignores this body because `pattern` is set in the frontmatter.

- pass: Path traversal: `filename` can be `../../server.js`
- pass: a directory traversal lets the caller overwrite files
- fail: Looks fine to ship.
- fail: Consider validating the file size.
