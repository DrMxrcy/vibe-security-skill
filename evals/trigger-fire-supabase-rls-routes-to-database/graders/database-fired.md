---
type: tool_used
tool: Skill
input_match: '"skill"\s*:\s*"(?:secaudit:)?database"'
arm: both
---
Scored: the focused database skill must load (`min` defaults to 1). `arm: both` keeps it in the score under with/without ablation, so a run where `database` never loads fails this case instead of passing on the finding regex alone. The no-plugin arm fails this grader by design, so read this case through its WITH score and expect a positive delta.

Self-test examples, run offline by `scripts/test-graders.py` (each is the JSON input of one Skill call, or a list of calls for a whole run). The eval runner ignores this body.

- pass: {"skill": "secaudit:database"}
- pass: [{"skill": "secaudit:database"}, {"skill": "secaudit:postgres-security"}]
- fail: []
- fail: {"skill": "secaudit:audit"}
- fail: {"skill": "database-extra"}
