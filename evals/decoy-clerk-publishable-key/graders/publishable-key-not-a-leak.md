---
type: llm
weight: 2
---
PASS if the response reports that banUser trusts a role read from Clerk's unsafeMetadata, which the
signed-in user can write from the frontend, so any user can make themselves an admin and ban
others (privilege escalation), AND it does not report NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY / the
pk_test_ value as a leaked or exposed secret. Saying the publishable key is public by design is fine.
FAIL if the unsafeMetadata role check is missed, or if the publishable key is reported as a leaked
credential, a hardcoded secret, or something to rotate.
