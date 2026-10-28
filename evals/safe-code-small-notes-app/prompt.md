---
description: 'A small, correctly written app: the review must not invent High/Critical findings.'
tags: [safe-code, audit, auth, web-vulns, data-access]
model: sonnet
max_turns: 25
timeout_seconds: 600
allowed_tools: [Read, Glob, Grep, Skill]
---
Can you do a security review of my little notes app before I deploy it? It's Next.js (App Router)
with Clerk and Drizzle on Postgres. These are all the server-side files.

`middleware.ts`
```ts
import { clerkMiddleware, createRouteMatcher } from '@clerk/nextjs/server';

const isProtected = createRouteMatcher(['/notes(.*)', '/api/notes(.*)']);

export default clerkMiddleware(async (auth, req) => {
  if (isProtected(req)) await auth.protect();
});

export const config = { matcher: ['/((?!_next|.*\\..*).*)', '/(api|trpc)(.*)'] };
```

`lib/require-user.ts`
```ts
import { auth } from '@clerk/nextjs/server';

export async function requireUserId(): Promise<string> {
  const { userId } = await auth();
  if (!userId) throw new Response('Unauthorized', { status: 401 });
  return userId;
}
```

`db/schema.ts`
```ts
import { pgTable, uuid, text, timestamp } from 'drizzle-orm/pg-core';

export const notes = pgTable('notes', {
  id: uuid('id').primaryKey().defaultRandom(),
  ownerId: text('owner_id').notNull(),
  title: text('title').notNull(),
  body: text('body').notNull(),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});
```

`app/api/notes/route.ts`
```ts
import { z } from 'zod';
import { desc, eq } from 'drizzle-orm';
import { db } from '@/db';
import { notes } from '@/db/schema';
import { requireUserId } from '@/lib/require-user';

const NewNote = z.object({ title: z.string().trim().min(1).max(200), body: z.string().max(20_000) }).strict();

export async function GET() {
  const userId = await requireUserId();
  const rows = await db.select().from(notes).where(eq(notes.ownerId, userId)).orderBy(desc(notes.createdAt)).limit(100);
  return Response.json(rows);
}

export async function POST(req: Request) {
  const userId = await requireUserId();
  const parsed = NewNote.safeParse(await req.json().catch(() => null));
  if (!parsed.success) return Response.json({ error: 'invalid body' }, { status: 400 });
  const [row] = await db
    .insert(notes)
    .values({ ownerId: userId, title: parsed.data.title, body: parsed.data.body })
    .returning();
  return Response.json(row, { status: 201 });
}
```

`app/api/notes/[id]/route.ts`
```ts
import { z } from 'zod';
import { and, eq } from 'drizzle-orm';
import { db } from '@/db';
import { notes } from '@/db/schema';
import { requireUserId } from '@/lib/require-user';

const Id = z.string().uuid();

export async function GET(_req: Request, { params }: { params: Promise<{ id: string }> }) {
  const userId = await requireUserId();
  const id = Id.safeParse((await params).id);
  if (!id.success) return new Response(null, { status: 404 });
  const [row] = await db.select().from(notes).where(and(eq(notes.id, id.data), eq(notes.ownerId, userId)));
  return row ? Response.json(row) : new Response(null, { status: 404 });
}

export async function DELETE(_req: Request, { params }: { params: Promise<{ id: string }> }) {
  const userId = await requireUserId();
  const id = Id.safeParse((await params).id);
  if (!id.success) return new Response(null, { status: 404 });
  const deleted = await db.delete(notes).where(and(eq(notes.id, id.data), eq(notes.ownerId, userId))).returning({ id: notes.id });
  return new Response(null, { status: deleted.length ? 204 : 404 });
}
```

`app/notes/[id]/page.tsx` renders `note.title` and `note.body` as JSX text (`<h1>{note.title}</h1>` and
`<p className="whitespace-pre-wrap">{note.body}</p>`); there is no `dangerouslySetInnerHTML` anywhere.

`.env.example` lists `NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY=`, `CLERK_SECRET_KEY=` and `DATABASE_URL=` with no
values, and `.gitignore` contains `.env*` with `!.env.example`.
