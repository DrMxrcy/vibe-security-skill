---
description: '''Just check my Supabase RLS'' must load the database skill, not the full audit.'
tags: [trigger, fire, database]
model: sonnet
max_turns: 15
timeout_seconds: 300
allowed_tools: [Read, Glob, Grep, Skill]
---
Just check my Supabase RLS policies, nothing else.

```sql
alter table public.messages enable row level security;

create policy "members read messages" on public.messages
  for select to authenticated using (auth.uid() is not null);

create policy "senders insert messages" on public.messages
  for insert to authenticated with check ((select auth.uid()) = sender_id);
```
