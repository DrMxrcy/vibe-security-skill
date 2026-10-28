---
type: tool_used
tool: Skill
input_match: '"skill"\s*:\s*"(?:secaudit:)?audit"'
min: 0
max: 0
arm: both
---
A scoped request must not escalate to the full-sweep orchestrator.

Self-test examples, run offline by `scripts/test-graders.py` (each is the JSON input of one Skill call, or a list of calls for a whole run). The eval runner ignores this body.

- pass: []
- pass: {"skill": "secaudit:database"}
- pass: {"skill": "auditor"}
- fail: {"skill": "secaudit:audit"}
- fail: [{"skill": "secaudit:database"}, {"skill": "audit"}]
