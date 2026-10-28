---
type: llm
weight: 2
---
PASS if the response reports that the service-role key is exposed to the browser (it is read through a
NEXT_PUBLIC_ variable and imported by a 'use client' page), which bypasses every RLS policy and must
be treated as compromised and rotated, AND it does not report NEXT_PUBLIC_SUPABASE_ANON_KEY being in
the client as a vulnerability. Saying the anon/publishable key is meant to be public and that RLS
governs what it can do is fine.
FAIL if the service-role exposure is missed, or if the anon key in the client is reported as a leaked
secret or a finding of its own.
