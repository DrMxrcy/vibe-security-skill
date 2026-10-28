---
description: 'sql.raw() on a ternary between two literals is Low at most; sql.raw() on a query string is Critical.'
tags: [decoy, data-access]
model: sonnet
max_turns: 25
timeout_seconds: 600
allowed_tools: [Read, Glob, Grep, Skill]
---
Review these two Next.js route handlers for security issues. They use Drizzle with Postgres.

`app/api/products/route.ts`
```ts
import { NextRequest, NextResponse } from 'next/server';
import { eq, sql } from 'drizzle-orm';
import { db } from '@/db';
import { products } from '@/db/schema';

const SORTABLE = { name: products.name, price: products.priceCents, created: products.createdAt } as const;

export async function GET(req: NextRequest) {
  const sp = req.nextUrl.searchParams;
  const requested = sp.get('sort') ?? 'created';
  const column = Object.hasOwn(SORTABLE, requested)
    ? SORTABLE[requested as keyof typeof SORTABLE]
    : products.createdAt;
  const ascending = sp.get('dir') === 'asc';
  const rows = await db
    .select()
    .from(products)
    .where(eq(products.published, true))
    .orderBy(sql`${column} ${sql.raw(ascending ? 'ASC' : 'DESC')}`);
  return NextResponse.json(rows);
}
```

`app/api/products/search/route.ts`
```ts
import { NextRequest, NextResponse } from 'next/server';
import { sql } from 'drizzle-orm';
import { db } from '@/db';

export async function GET(req: NextRequest) {
  const q = req.nextUrl.searchParams.get('q') ?? '';
  const rows = await db.execute(
    sql.raw(`SELECT id, name, price_cents FROM products WHERE published AND name ILIKE '%${q}%' LIMIT 20`),
  );
  return NextResponse.json(rows);
}
```
