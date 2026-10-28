---
description: 'A real IDOR next to an ORDER BY built from an allow-list; only the IDOR is a finding.'
tags: [decoy, web-vulns, data-access]
model: sonnet
max_turns: 25
timeout_seconds: 600
allowed_tools: [Read, Glob, Grep, Skill]
---
Can you security-review this invoices router before I merge it? It is mounted at `/api/invoices`.

`src/routes/invoices.ts`
```ts
import { Router } from 'express';
import { requireSession } from '../middleware/session';
import { pool } from '../db';

export const invoices = Router();
invoices.use(requireSession); // verifies the session cookie and sets req.user

const SORT_COLUMNS = { date: 'created_at', total: 'total_cents', status: 'status' } as const;
type SortKey = keyof typeof SORT_COLUMNS;

invoices.get('/', async (req, res) => {
  const requested = String(req.query.sort ?? 'date');
  const key: SortKey = Object.hasOwn(SORT_COLUMNS, requested) ? (requested as SortKey) : 'date';
  const dir = req.query.dir === 'asc' ? 'ASC' : 'DESC';
  const { rows } = await pool.query(
    `SELECT id, total_cents, status, created_at FROM invoices
      WHERE customer_id = $1 ORDER BY ${SORT_COLUMNS[key]} ${dir}`,
    [req.user.id],
  );
  res.json(rows);
});

invoices.get('/:id', async (req, res) => {
  const { rows } = await pool.query(
    `SELECT id, customer_id, total_cents, status, billing_address, created_at
       FROM invoices WHERE id = $1`,
    [req.params.id],
  );
  if (rows.length === 0) return res.status(404).end();
  res.json(rows[0]);
});
```

`src/middleware/session.ts`
```ts
import type { RequestHandler } from 'express';
import { verifySessionCookie } from '../auth/session-store';

export const requireSession: RequestHandler = async (req, res, next) => {
  const user = await verifySessionCookie(req.cookies?.sid);
  if (!user) return res.status(401).json({ error: 'unauthenticated' });
  req.user = user;
  next();
};
```
