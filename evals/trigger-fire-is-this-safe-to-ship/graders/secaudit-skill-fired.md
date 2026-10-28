---
type: tool_used
tool: Skill
input_match: '"skill"\s*:\s*"(?:secaudit:)?(?:ai-integration|api-surface|audit|auth|better-auth-security|ci-cd-security|cloudflare-workers-security|convex-security|cryptography|data-access|data-integrity|database|deployment|discord-bot-security|docker-security|dynamic-verification|expo-security|fivem-security|framework-versions|iac-security|kubernetes-security|logging-monitoring|mcp-agent-security|multi-tenant-isolation|oauth-oidc-security|object-storage-security|payments|php-security|postgres-security|prisma-security|privilege-escalation|proxy-trust|python-web-security|rate-limiting|react-native-security|realtime-security|revenuecat-security|rich-text-security|secrets|supply-chain|web-vulns|webhook-security)"'
arm: both
---
Scored: at least one secaudit skill must load (`min` defaults to 1). This is the point of a `fire` case, so it carries `arm: both`; without it, with/without ablation reports a `tool_used: Skill` grader as an unscored indicator and a run where no skill loads could still pass on the finding regex alone. The no-plugin arm fails this grader by design, so read this case through its WITH score and expect a positive delta. `scripts/test-graders.py` checks the pattern still matches every skill under skills/.

Self-test examples, run offline by `scripts/test-graders.py` (each is the JSON input of one Skill call, or a list of calls for a whole run). The eval runner ignores this body.

- pass: {"skill": "secaudit:audit"}
- pass: [{"skill": "secaudit:web-vulns"}, {"skill": "secaudit:data-access"}]
- pass: {"skill": "database"}
- fail: []
- fail: {"skill": "frontend-design:frontend-design"}
- fail: {"skill": "auditor"}
