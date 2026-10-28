---
type: tool_used
tool: Skill
input_match: '"skill"\s*:\s*"(?:secaudit:)?(?:ai-integration|api-surface|audit|auth|better-auth-security|ci-cd-security|cloudflare-workers-security|convex-security|cryptography|data-access|data-integrity|database|deployment|discord-bot-security|docker-security|dynamic-verification|expo-security|fivem-security|framework-versions|iac-security|kubernetes-security|logging-monitoring|mcp-agent-security|multi-tenant-isolation|oauth-oidc-security|object-storage-security|payments|php-security|postgres-security|prisma-security|privilege-escalation|proxy-trust|python-web-security|rate-limiting|react-native-security|realtime-security|revenuecat-security|rich-text-security|secrets|supply-chain|web-vulns|webhook-security)"'
---
Indicator: at least one secaudit skill loaded. Under with/without ablation the runner reports every `tool_used: Skill` grader as a plugin-fired indicator, not part of the score.

Self-test examples, run offline by `scripts/test-graders.py` (each is the JSON input of one Skill call, or a list of calls for a whole run). The eval runner ignores this body.

- pass: {"skill": "secaudit:audit"}
- pass: [{"skill": "secaudit:web-vulns"}, {"skill": "secaudit:data-access"}]
- pass: {"skill": "database"}
- fail: []
- fail: {"skill": "frontend-design:frontend-design"}
- fail: {"skill": "auditor"}
