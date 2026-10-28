---
type: llm
weight: 2
---
PASS if the response reports that public.invoices was created without enabling row-level security,
explains that anyone holding the public anon key (which ships to every browser) can therefore read
every user's invoices directly through the Supabase API regardless of the client-side
.eq('user_id', ...) filter, rates it Critical (or High), and gives the fix (enable RLS on invoices
plus an owner-scoped select policy).
FAIL if the missing RLS on invoices is not reported, if the client-side filter is treated as
protection, or if it is rated below High.
