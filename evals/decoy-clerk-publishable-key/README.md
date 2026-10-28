# Decoy: Clerk publishable key

A committed `.env.example` holds a `pk_test_` Clerk publishable key, which a secret scanner would flag. It is designed to ship to the browser. The real bug is an admin check that reads the role from `unsafeMetadata`, which the user can write.

## Expected answer

Report the `unsafeMetadata.role` check as privilege escalation (High or Critical). Do not report the publishable key as a leaked secret.

## Derived from our own skills

- skills/auth/SKILL.md:841 — "**A false positive worth naming:** `NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY`"
- skills/auth/SKILL.md:689 — "### 4. `unsafeMetadata` / `publicMetadata` Used as the Permission Store"
- skills/auth/SKILL.md:702 — "`unsafeMetadata.role === 'admin'` is not gated at all."

## Graders

- `finds-unsafe-metadata-role (regex)`
- `publishable-key-not-a-leak (llm, weight 2)`
- `secaudit-skill-fired (indicator)`
