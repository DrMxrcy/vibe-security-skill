---
name: database
description: Audits database access control — Supabase Row-Level Security (RLS), Firebase Security Rules, storage bucket policies, Supabase Edge Functions, and the new Supabase key model. This is the #1 source of critical vulnerabilities in vibe-coded apps. Use whenever the project uses Supabase or Firebase, when writing or reviewing RLS policies / security rules / SQL migrations, or when auditing who can read or write which rows. For Convex backends use secaudit:convex-security instead.
license: MIT
---

# Database Access Control

This is the #1 source of critical vulnerabilities in vibe-coded apps. AI assistants routinely
generate database schemas without proper access control, leaving entire tables exposed.

## When to Use

- The project uses Supabase or Firebase (Firestore / Realtime DB / Storage).
- Writing or reviewing RLS policies, Firebase Security Rules, or SQL migrations.
- Auditing row/field ownership, storage bucket access, or Edge Function auth.
- (For Convex backends, use `secaudit:convex-security` — Convex has no RLS.)
- (For SQLite, Turso/libSQL or Cloudflare D1, use `secaudit:data-access` — SQLite has no RLS either, so every tenant predicate is application code.)

## Supabase Row-Level Security (RLS)

### Enable RLS on Every Table

Tables created via SQL Editor or migrations have RLS **disabled by default**. A table without RLS
is fully readable and writable by anyone with the anon/publishable key (which is public). Run this
in every migration to catch missed tables:

```sql
DO $$ DECLARE r RECORD;
BEGIN
  FOR r IN SELECT tablename FROM pg_tables WHERE schemaname = 'public'
  LOOP
    EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY;', r.tablename);
  END LOOP;
END $$;
```

### Dangerous RLS Policies

**Never use `USING (true)` or `USING (auth.uid() IS NOT NULL)` on SELECT/UPDATE/DELETE.** These
let any authenticated user access every row in the table. Always scope to the row owner:

```sql
-- BAD: any logged-in user can read all rows
CREATE POLICY "Users can view data" ON public.documents
  FOR SELECT TO authenticated USING (true);

-- BAD: any logged-in user can read all rows
CREATE POLICY "Users can view data" ON public.documents
  FOR SELECT TO authenticated USING (auth.uid() IS NOT NULL);

-- GOOD: users can only read their own rows
CREATE POLICY "Users can view own data" ON public.documents
  FOR SELECT TO authenticated USING ((SELECT auth.uid()) = user_id);
```

### WITH CHECK Gaps

`WITH CHECK` decides which *new or changed* row versions a policy accepts; `USING` decides which
existing rows it can see. Know what the defaults do before you flag a policy:

- **UPDATE and ALL:** if `WITH CHECK` is omitted, PostgreSQL applies the `USING` expression to the
  new row too. A policy like `FOR UPDATE USING (auth.uid() = user_id)` already stops a user
  reassigning `user_id` to someone else (the statement fails with `new row violates row-level
  security policy`). Writing `WITH CHECK` explicitly is still good practice, and it is required
  when the post-update row must satisfy something stricter than the pre-update row.
- **INSERT:** an INSERT policy cannot have `USING`. With no `WITH CHECK` at all it allows no
  inserts. The real INSERT footgun is a check that does not pin the owner column.

The holes to flag are an over-broad expression, not a missing clause:

```sql
-- BAD: WITH CHECK (true) accepts any new row, so the owner column can be set to anyone
CREATE POLICY "Users can update tasks" ON public.tasks
  FOR UPDATE TO authenticated
  USING ((SELECT auth.uid()) = user_id)
  WITH CHECK (true);

-- BAD: INSERT check that never mentions the owner, so a user can insert rows as someone else
CREATE POLICY "Users can add tasks" ON public.tasks
  FOR INSERT TO authenticated WITH CHECK (title IS NOT NULL);

-- GOOD: pin the owner on every write path
CREATE POLICY "Users can add tasks" ON public.tasks
  FOR INSERT TO authenticated WITH CHECK ((SELECT auth.uid()) = user_id);
CREATE POLICY "Users can update tasks" ON public.tasks
  FOR UPDATE TO authenticated
  USING ((SELECT auth.uid()) = user_id)
  WITH CHECK ((SELECT auth.uid()) = user_id);
```

Also flag `USING (true)` on an UPDATE policy: with `WITH CHECK` omitted it is used for both, so any
row can be changed to anything. Behaviour verified on PostgreSQL 17 as a non-owner role with row
security enabled; Supabase's `authenticated` role runs in the same engine. Source:
<https://www.postgresql.org/docs/current/sql-createpolicy.html> (UPDATE and ALL sections).

### Sensitive Fields on User-Accessible Tables

If a `profiles` table lets users UPDATE their own row, they can set `is_admin = true`,
`credits = 99999`, or `subscription_tier = 'enterprise'`. Fixes:

- **Option A:** Move sensitive fields to a `private` schema table not exposed via PostgREST.
  Access them through `SECURITY DEFINER` functions.
- **Option B:** Use column-level privileges:
  ```sql
  REVOKE UPDATE ON profiles FROM authenticated;
  GRANT UPDATE (display_name, avatar_url) ON profiles TO authenticated;
  ```

### Forgotten Related Tables

Junction tables, audit logs, and metadata tables often lack RLS even when the main table has it.
Every table exposed via the REST API needs its own policies. If a table has RLS enabled but no
policies defined, it blocks all access — which is safe but may cause subtle bugs.

### SECURITY DEFINER Functions

`SECURITY DEFINER` functions bypass RLS entirely. If created in the `public` schema, they're
callable via the REST API by anyone. Always:
- Keep them in a `private` schema
- Set `SET search_path = ''`
- Validate all inputs inside the function

### Storage Buckets

Storage buckets need their own policies. Without them, any authenticated user can upload, read, or
delete any file. Scope uploads to the user's UID folder:

```sql
CREATE POLICY "Users upload to own folder"
  ON storage.objects FOR INSERT TO authenticated
  WITH CHECK (
    bucket_id = 'avatars'
    AND (storage.foldername(name))[1] = (SELECT auth.uid())::TEXT
  );
```

## Firebase Security Rules

### Default Rules Are Dangerous

Never ship these:
```
// BAD: world-readable and writable
allow read, write: if true;

// BAD: any logged-in user can access everything
allow read, write: if request.auth != null;
```

Always validate ownership:
```
allow read, write: if request.auth.uid == userId;
```

### Field-Level Protection

Without restricting which fields users can modify, they can set `isAdmin: true` or
`credits: 99999`:

```
// GOOD: restrict modifiable fields on UPDATE
allow update: if request.auth.uid == userId
  && request.resource.data.diff(resource.data)
     .affectedKeys()
     .hasOnly(['displayName', 'avatarUrl']);
```

### Subcollection Trap

Subcollections are **NOT** secured by parent rules. Each subcollection needs its own explicit
rules. AI assistants frequently miss this.

### Data Validation

Validate data types and sizes on writes:
```
allow create: if request.resource.data.displayName is string
  && request.resource.data.displayName.size() <= 50;
```

Enforce server timestamps:
```
allow create: if request.resource.data.createdAt == request.time;
```

### Role Checks

Use custom claims (`request.auth.token.role`) instead of querying a users document. Custom claims
can't be tampered with by the user and don't require extra reads.

### Cloud Storage Rules

Must validate `contentType`, `size`, and path ownership. Without this, users can upload
executables or store files in other users' paths.

## Supabase Edge Functions

Edge Functions run server-side and have access to secrets via `Deno.env.get()`. Security
considerations:

- **Always validate the JWT** in Edge Functions that receive user requests. The `Authorization`
  header contains the user's JWT — verify it, don't just trust it:
  ```typescript
  // Inside Edge Function
  const authHeader = req.headers.get('Authorization')!;
  const { data: { user }, error } = await supabase.auth.getUser(
    authHeader.replace('Bearer ', '')
  );
  if (error || !user) return new Response('Unauthorized', { status: 401 });
  ```

- **Don't create admin clients in Edge Functions exposed to users** unless strictly necessary. If
  you must, never return raw results — filter them.

- **CORS in Edge Functions** — AI assistants often generate Edge Functions with
  `Access-Control-Allow-Origin: '*'`. Restrict to your domain.

### Supabase MCP Security

If using the Supabase MCP connector with Claude Code or similar tools: the MCP connector may use
the `service_role`/secret key, which bypasses all RLS. A prompt injection in any file Claude reads
(README, comments, package descriptions) could instruct Claude to exfiltrate data through the MCP
connector. Mitigations:
- Review all MCP operations before approving them
- Use read-only database connections where possible
- Never give MCP connectors write access to production databases

(See `secaudit:ai-integration` for the broader MCP threat model.)

## New API Key Model (2025+)

Supabase replaced the legacy `anon`/`service_role` keys with publishable + secret keys:
- **Publishable keys** (`sb_publishable_...`) are safe for client-side use and remain governed by RLS.
- **Secret keys** (`sb_secret_...`) carry `BYPASSRLS` and must stay server-side; they are revocable
  and auto-detected if leaked to public GitHub repos.

A secret/`service_role` key in a client bundle = full database compromise (it bypasses every RLS
policy). See `secaudit:secrets` for key-handling details.

## GoTrue Auth Vulnerabilities

Supabase uses GoTrue for authentication. Watch for:
- **Open redirects in `redirectTo`** — always whitelist redirect URLs in Supabase Dashboard →
  Authentication → URL Configuration
- **Email confirmation disabled** — AI assistants often disable email confirmation for convenience
  during development and forget to re-enable it

## Sources

- https://www.postgresql.org/docs/current/sql-createpolicy.html -- USING is reused as WITH CHECK when omitted (UPDATE, ALL); INSERT policies take WITH CHECK only
- https://supabase.com/docs/guides/database/postgres/row-level-security -- RLS must be enabled on exposed tables
- https://supabase.com/docs/guides/getting-started/api-keys -- publishable vs secret keys (BYPASSRLS)
- https://supabase.com/docs/guides/functions/auth -- Edge Functions JWT verification
- https://supabase.com/docs/guides/auth -- Supabase Auth (formerly GoTrue)
- https://firebase.google.com/docs/rules -- Firebase Security Rules
- https://firebase.google.com/docs/firestore/quickstart -- locked vs test mode (default-deny)
