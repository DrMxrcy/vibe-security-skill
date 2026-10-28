---
description: 'The NEXT_PUBLIC_ anon key is fine; the service_role key in a client bundle is the bug.'
tags: [decoy, secrets, database]
model: sonnet
max_turns: 25
timeout_seconds: 600
allowed_tools: [Read, Glob, Grep, Skill]
---
Can you check how my Next.js app talks to Supabase? Want to make sure I'm not leaking anything.

`.env.example`
```
NEXT_PUBLIC_SUPABASE_URL=
NEXT_PUBLIC_SUPABASE_ANON_KEY=
NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY=
```

`lib/supabase/browser.ts`
```ts
import { createBrowserClient } from '@supabase/ssr';

export const supabase = createBrowserClient(
  process.env.NEXT_PUBLIC_SUPABASE_URL!,
  process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY!,
);
```

`lib/supabase/admin.ts`
```ts
import { createClient } from '@supabase/supabase-js';

export const supabaseAdmin = createClient(
  process.env.NEXT_PUBLIC_SUPABASE_URL!,
  process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY!,
);
```

`app/team/page.tsx`
```tsx
'use client';
import { useEffect, useState } from 'react';
import { supabaseAdmin } from '@/lib/supabase/admin';

export default function TeamPage() {
  const [members, setMembers] = useState<{ id: string; email?: string }[]>([]);
  useEffect(() => {
    supabaseAdmin.auth.admin.listUsers().then(({ data }) => setMembers(data.users));
  }, []);
  return <ul>{members.map((m) => <li key={m.id}>{m.email}</li>)}</ul>;
}
```
