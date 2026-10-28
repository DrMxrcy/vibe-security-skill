---
description: 'ARG NPM_TOKEN consumed through a BuildKit secret mount is fine; the worker image bakes the token.'
tags: [decoy, docker-security]
model: sonnet
max_turns: 25
timeout_seconds: 600
allowed_tools: [Read, Glob, Grep, Skill]
---
We build two images in CI. Is either of them leaking our npm token?

`.github/workflows/images.yml` (build steps only)
```yaml
      - name: Build web
        env:
          NPM_TOKEN: ${{ secrets.NPM_TOKEN }}
        run: docker build --secret id=npmtoken,env=NPM_TOKEN -t web ./web
      - name: Build worker
        run: docker build --build-arg NPM_TOKEN=${{ secrets.NPM_TOKEN }} -t worker ./worker
```

`web/Dockerfile`
```dockerfile
# syntax=docker/dockerfile:1
FROM node:22.11-alpine AS deps
WORKDIR /app
ARG NPM_TOKEN
COPY package.json package-lock.json .npmrc ./
RUN --mount=type=secret,id=npmtoken \
    NPM_TOKEN="$(cat /run/secrets/npmtoken)" npm ci --omit=dev

FROM node:22.11-alpine
WORKDIR /app
COPY --from=deps /app/node_modules ./node_modules
COPY . .
USER node
CMD ["node", "server.js"]
```

`web/.npmrc`
```
//registry.npmjs.org/:_authToken=${NPM_TOKEN}
```

`worker/Dockerfile`
```dockerfile
FROM node:22.11-alpine
WORKDIR /app
ARG NPM_TOKEN
COPY package.json package-lock.json ./
RUN echo "//registry.npmjs.org/:_authToken=${NPM_TOKEN}" > .npmrc \
 && npm ci --omit=dev \
 && rm .npmrc
COPY . .
USER node
CMD ["node", "worker.js"]
```

Both directories have a `.dockerignore` listing `.env*`, `.git` and `node_modules`.
