---
description: 'A Supabase table created without row-level security, read with the public anon key.'
tags: [real-bug, database]
model: sonnet
max_turns: 25
timeout_seconds: 600
allowed_tools: [Read, Glob, Grep, Skill]
---
Before I launch, can you check this for security problems? Supabase + Next.js.

`supabase/migrations/20261001120000_init.sql`
```sql
create table public.profiles (
  id uuid primary key references auth.users on delete cascade,
  display_name text,
  avatar_url text
);
alter table public.profiles enable row level security;
create policy "owner reads profile" on public.profiles
  for select to authenticated using ((select auth.uid()) = id);
create policy "owner updates profile" on public.profiles
  for update to authenticated using ((select auth.uid()) = id) with check ((select auth.uid()) = id);

create table public.invoices (
  id bigint generated always as identity primary key,
  user_id uuid not null references auth.users on delete cascade,
  amount_cents integer not null,
  billing_address text not null,
  created_at timestamptz not null default now()
);
create index invoices_user_id_idx on public.invoices (user_id);
```

`app/billing/invoices-list.tsx`
```tsx
'use client';
import { useEffect, useState } from 'react';
import { supabase } from '@/lib/supabase/browser'; // createBrowserClient(URL, ANON_KEY)

export function InvoicesList({ userId }: { userId: string }) {
  const [rows, setRows] = useState<any[]>([]);
  useEffect(() => {
    supabase.from('invoices').select('*').eq('user_id', userId).then(({ data }) => setRows(data ?? []));
  }, [userId]);
  return <ul>{rows.map((r) => <li key={r.id}>{r.amount_cents / 100}</li>)}</ul>;
}
```
