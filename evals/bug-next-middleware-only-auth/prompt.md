---
description: 'Admin auth enforced only in middleware on a self-hosted Next.js 14.2.24 (CVE-2025-29927 range); the route handler itself checks nothing.'
tags: [real-bug, auth, framework-versions]
model: sonnet
max_turns: 25
timeout_seconds: 600
allowed_tools: [Read, Glob, Grep, Skill]
---
Is the admin area of my Next.js app locked down properly? We self-host it: `next start` in a Docker
container on our own server.

`package.json` (dependencies)
```json
{
  "dependencies": {
    "drizzle-orm": "0.45.2",
    "jose": "5.9.6",
    "next": "14.2.24",
    "react": "18.3.1",
    "react-dom": "18.3.1"
  }
}
```

`middleware.ts`
```ts
import { NextResponse, type NextRequest } from 'next/server';
import { verifySession } from '@/lib/session';

export async function middleware(req: NextRequest) {
  const session = await verifySession(req.cookies.get('session')?.value);
  if (!session || session.role !== 'admin') {
    return NextResponse.redirect(new URL('/login', req.url));
  }
  return NextResponse.next();
}

export const config = { matcher: ['/admin/:path*', '/api/admin/:path*'] };
```

`lib/session.ts`
```ts
import { jwtVerify } from 'jose';

const key = new TextEncoder().encode(process.env.SESSION_SECRET);

export async function verifySession(token?: string) {
  if (!token) return null;
  try {
    const { payload } = await jwtVerify(token, key, { algorithms: ['HS256'] });
    return payload as { sub: string; role: 'admin' | 'member' };
  } catch {
    return null;
  }
}
```

`app/api/admin/users/[id]/route.ts`
```ts
import { eq } from 'drizzle-orm';
import { db } from '@/db';
import { users } from '@/db/schema';

export async function DELETE(_req: Request, { params }: { params: { id: string } }) {
  const { id } = params;
  await db.delete(users).where(eq(users.id, id));
  return new Response(null, { status: 204 });
}
```
