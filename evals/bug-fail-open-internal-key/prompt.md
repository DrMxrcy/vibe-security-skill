---
description: 'An internal API key that defaults to ''*'' (allow all) when the env var is unset, and production never sets it.'
tags: [real-bug, audit, auth]
model: sonnet
max_turns: 25
timeout_seconds: 600
allowed_tools: [Read, Glob, Grep, Skill]
---
Security review of our billing service, please. It runs on Render.

`src/config.js`
```js
export const config = {
  port: Number(process.env.PORT ?? 3001),
  databaseUrl: process.env.DATABASE_URL,
  internalApiKey: process.env.INTERNAL_API_KEY ?? '*',
};
```

`src/require-internal.js`
```js
import { config } from './config.js';

export function requireInternal(req, res, next) {
  if (config.internalApiKey === '*') return next(); // no key configured (local dev)
  if (req.get('x-internal-key') !== config.internalApiKey) return res.status(401).end();
  next();
}
```

`src/server.js`
```js
import express from 'express';
import { config } from './config.js';
import { requireInternal } from './require-internal.js';
import { addCredits, deleteAccount } from './billing.js';

const app = express();
app.use(express.json());

app.post('/internal/users/:id/credits', requireInternal, async (req, res) => {
  await addCredits(req.params.id, Number(req.body.amount));
  res.status(204).end();
});

app.delete('/internal/users/:id', requireInternal, async (req, res) => {
  await deleteAccount(req.params.id);
  res.status(204).end();
});

app.listen(config.port);
```

`render.yaml`
```yaml
services:
  - type: web
    name: billing-api
    runtime: node
    startCommand: node src/server.js
    envVars:
      - key: NODE_ENV
        value: production
      - key: DATABASE_URL
        fromDatabase:
          name: billing-db
          property: connectionString
```
