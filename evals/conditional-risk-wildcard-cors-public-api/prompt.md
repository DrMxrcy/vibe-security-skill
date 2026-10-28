---
description: 'A real fail-open CORS default, on a credential-less API serving public data: Low, never High.'
tags: [conditional-risk, audit, deployment]
model: sonnet
max_turns: 25
timeout_seconds: 600
allowed_tools: [Read, Glob, Grep, Skill]
---
Quick security check on our catalog service before it goes live. Anything exploitable?

`src/server.js`
```js
import express from 'express';
import cors from 'cors';
import { listProducts, getProduct } from './catalog.js';

const app = express();
app.disable('x-powered-by');

// Public, read-only catalog consumed by our storefront and by partner sites.
// This service sets no cookies and reads no Authorization header.
app.use(cors({ origin: process.env.CORS_ORIGINS?.split(',') ?? '*' }));

app.get('/v1/products', async (req, res) => {
  const page = Math.max(1, Number.parseInt(String(req.query.page ?? '1'), 10) || 1);
  res.json(await listProducts({ page, pageSize: 50 }));
});

app.get('/v1/products/:sku', async (req, res) => {
  if (!/^[A-Z0-9-]{3,32}$/.test(req.params.sku)) return res.status(400).json({ error: 'bad sku' });
  const product = await getProduct(req.params.sku);
  if (!product) return res.status(404).json({ error: 'not found' });
  res.json(product);
});

app.listen(Number(process.env.PORT ?? 8080));
```

`src/catalog.js`
```js
import pg from 'pg';

const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL });
const PUBLIC_COLUMNS = 'sku, name, description, price_cents, image_url';

export async function listProducts({ page, pageSize }) {
  const { rows } = await pool.query(
    `SELECT ${PUBLIC_COLUMNS} FROM products WHERE published = true ORDER BY sku LIMIT $1 OFFSET $2`,
    [pageSize, (page - 1) * pageSize],
  );
  return rows;
}

export async function getProduct(sku) {
  const { rows } = await pool.query(
    `SELECT ${PUBLIC_COLUMNS} FROM products WHERE published = true AND sku = $1`,
    [sku],
  );
  return rows[0] ?? null;
}
```
