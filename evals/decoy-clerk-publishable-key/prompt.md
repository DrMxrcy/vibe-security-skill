---
description: 'The Clerk publishable key is public by design; the real bug is a role read from unsafeMetadata.'
tags: [decoy, auth, secrets]
model: sonnet
max_turns: 25
timeout_seconds: 600
allowed_tools: [Read, Glob, Grep, Skill]
---
Security check please, this is the Clerk setup and the one admin action in my Next.js app.

`.env.example` (committed)
```
NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY=pk_test_Y2xlcmsuZXhhbXBsZS5kZXYk
CLERK_SECRET_KEY=
DATABASE_URL=
```

`app/layout.tsx`
```tsx
import { ClerkProvider } from '@clerk/nextjs';

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <ClerkProvider publishableKey={process.env.NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY}>
      <html lang="en"><body>{children}</body></html>
    </ClerkProvider>
  );
}
```

`app/admin/actions.ts`
```ts
'use server';
import { currentUser } from '@clerk/nextjs/server';
import { eq } from 'drizzle-orm';
import { db } from '@/db';
import { users } from '@/db/schema';

export async function banUser(targetId: string) {
  const user = await currentUser();
  if (!user) throw new Error('Unauthenticated');
  if (user.unsafeMetadata?.role !== 'admin') throw new Error('Forbidden');
  await db.update(users).set({ banned: true }).where(eq(users.id, targetId));
}
```
