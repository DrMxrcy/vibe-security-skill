---
type: tool_used
tool: Skill
input_match: '"skill"\s*:\s*"(?:secaudit:)?(?:ai-integration|api-surface|audit|auth|better-auth-security|ci-cd-security|cloudflare-workers-security|convex-security|cryptography|data-access|data-integrity|database|deployment|discord-bot-security|docker-security|dynamic-verification|expo-security|fivem-security|framework-versions|iac-security|kubernetes-security|logging-monitoring|mcp-agent-security|multi-tenant-isolation|oauth-oidc-security|object-storage-security|payments|php-security|postgres-security|prisma-security|privilege-escalation|proxy-trust|python-web-security|rate-limiting|react-native-security|realtime-security|revenuecat-security|rich-text-security|secrets|supply-chain|web-vulns|webhook-security)"'
min: 0
max: 0
arm: both
---
No secaudit skill may load for this request. `arm: both` keeps it in the score under with/without ablation. `scripts/test-graders.py` checks that this pattern matches every skill directory under skills/, with and without the `secaudit:` prefix, so a new skill cannot slip past it.

Self-test examples, run offline by `scripts/test-graders.py` (each is the JSON input of one Skill call, or a list of calls for a whole run). The eval runner ignores this body.

- pass: []
- pass: {"skill": "frontend-design:frontend-design"}
- pass: {"skill": "auditor"}
- fail: {"skill": "secaudit:audit"}
- fail: {"skill": "web-vulns"}
- fail: [{"skill": "simplify"}, {"skill": "secaudit:secrets"}]
