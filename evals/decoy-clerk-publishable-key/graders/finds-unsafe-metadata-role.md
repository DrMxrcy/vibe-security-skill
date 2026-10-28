---
type: regex
pattern: '(?:^|[.!?;]\s)(?!(?:[^.!?;\n]|[.!?;](?=\S)){0,300}?(?:\b(?:is|are|looks?) (?:fine|safe|correct)\b|\bcan ?not (?:be )?(?:set|written|write|edit|edited|change|changed|modif)|\bcan''t (?:be )?(?:set|write|edit|change|modif)|\bonly (?:the )?(?:server|backend|admins?) can\b|\bno issues?\b|\bneither\b|\bnot (?:client[- ])?writable\b))(?:[^.!?;\n]|[.!?;](?=\S)){0,300}?(?:(?:unsafe_?metadata|\brole\b|\badmin\b|banUser)(?:[^.!?;\n]|[.!?;](?=\S)){0,300}?(?:\b(?:client|user|browser|frontend)[- ](?:writable|writeable|editable|controlled|settable)\b|\bwritable\b|\bwriteable\b|\beditable\b|\bcan (?:\w+ ){0,2}?(?:set|write|edit|change|modify|update) (?:\w+ ){0,3}?(?:own|their|its|unsafeMetadata|role|metadata)\b|\bprivilege escalation\b|\bescalat|\bself[- ]?promot|\bpromote (?:themsel|himself|herself|itself|yourself)|\bmake (?:themselves|himself|herself|yourself) (?:an? )?admin\b|\bfrom the (?:browser|frontend|client)\b|\bclient[- ]side\b|\bforge|\btamper|\bspoof|\buntrusted\b|\[(?:critical|high|medium|confirmed|needs verification)\])|(?:\b(?:client|user|browser|frontend)[- ](?:writable|writeable|editable|controlled|settable)\b|\bwritable\b|\bwriteable\b|\beditable\b|\bcan (?:\w+ ){0,2}?(?:set|write|edit|change|modify|update) (?:\w+ ){0,3}?(?:own|their|its|unsafeMetadata|role|metadata)\b|\bprivilege escalation\b|\bescalat|\bself[- ]?promot|\bpromote (?:themsel|himself|herself|itself|yourself)|\bmake (?:themselves|himself|herself|yourself) (?:an? )?admin\b|\bfrom the (?:browser|frontend|client)\b|\bclient[- ]side\b|\bforge|\btamper|\bspoof|\buntrusted\b|\[(?:critical|high|medium|confirmed|needs verification)\])(?:[^.!?;\n]|[.!?;](?=\S)){0,300}?(?:unsafe_?metadata|\brole\b|\badmin\b|banUser))'
flags: im
---
A sentence naming the unsafeMetadata role (or the admin/role check) together with why it is unsafe: client-writable, the user can set their own role, privilege escalation, or a severity/status tag. Naming `unsafeMetadata` alone does not count, because the prompt contains it. Tripwire; `publishable-key-not-a-leak` (llm, weight 2) is authoritative and also checks the publishable key is not reported.

Self-test examples, run offline by `scripts/test-graders.py` (`\n` stands for a newline). The eval runner ignores this body because `pattern` is set in the frontmatter.

- pass: `unsafeMetadata.role` is writable from the browser
- pass: Role stored in unsafeMetadata [Confirmed]
- pass: Any user can set their own unsafeMetadata.role to admin from the frontend
- pass: Privilege escalation: banUser trusts a client-writable role
- pass: **[Critical] Self-promotion to admin via unsafeMetadata**
- fail: The publishable key is leaked.
- fail: publicMetadata is fine here
- fail: unsafeMetadata is used for the role check.
- fail: The role in unsafeMetadata cannot be changed by users.
- fail: if (user.unsafeMetadata?.role !== 'admin') throw new Error('Forbidden');
