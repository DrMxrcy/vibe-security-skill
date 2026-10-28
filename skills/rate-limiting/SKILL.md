---
name: rate-limiting
description: Audits rate limiting and abuse prevention — which endpoints need limits (auth, AI/LLM calls, email/SMS, file processing), why rate-limit counters must not live in client-writable tables, combining per-IP and per-user limits, and billing/spend caps. Use when adding or reviewing throttling, when an endpoint is expensive or brute-forceable, or when auditing for denial-of-service and denial-of-wallet risks.
license: MIT
---

# Rate Limiting & Abuse Prevention

## When to Use

- Adding or reviewing throttling on auth, AI, email/SMS, upload, or webhook-like endpoints.
- An endpoint is brute-forceable (login, OTP) or expensive (AI calls, file processing).
- Auditing for denial-of-service or denial-of-wallet (runaway billing).

## Where Rate Limiting Is Required

Every one of these endpoints needs rate limiting. AI assistants almost never add it:

- **Auth endpoints** — login, register, password reset, OTP verification, magic link. Without
  limits, attackers can brute-force passwords or enumerate accounts.
- **AI API calls** — Any endpoint that calls OpenAI, Anthropic, or similar. A single user can
  drain your entire monthly budget in minutes. (See `secaudit:ai-integration`.)
- **Email / SMS sending** — Attackers can use your app as a spam relay.
- **File processing** — Upload, resize, convert. CPU-intensive operations without limits enable
  denial-of-service.
- **Webhook-like endpoints** — Anything accepting external input at scale.
- **Code redemption** — join/invite codes and short PINs are guessable online; cap attempts per
  account and per IP (see `secaudit:cryptography` §8 for how to store them).
- **Realtime connections** — WebSocket/SSE connect attempts, open-connection counts and inbound
  message rates (see `secaudit:realtime-security`).

Retry loops, poison messages and cache stampedes multiply load without any client sending more requests; see `secaudit:data-integrity` §4 and §6.

## Don't Store Rate Limits in Public Tables

If rate limit counters live in a Supabase public table, users can reset their own counters via the
REST API. Use:

- **Upstash Redis** — Serverless Redis with built-in rate limiting primitives
- **Private schema table** — Not exposed via PostgREST
- **Middleware-level limiting** — At the edge or API gateway
- **In-memory stores** — For single-server deployments (Redis for multi-server)

On Cloudflare Workers, Workers KV is the wrong store for a counter: it is eventually consistent
(changes can take 60 seconds or more to propagate) and has no atomic increment, so concurrent
requests overwrite each other's count. Use a Durable Object instead — see
`secaudit:cloudflare-workers-security`.

## Combine Per-IP and Per-User Limiting

- IP-only limits are defeated by rotating IPs (trivial with VPNs or botnets)
- User-only limits are defeated by creating new accounts
- Use both together for effective protection

## Billing Protection

- Set billing alerts on every cloud provider (AWS, GCP, Vercel, etc.)
- Set **hard spending caps** on AI API providers (OpenAI, Anthropic)
- Use per-user usage quotas with hard limits, not just soft warnings
- Monitor for anomalous usage patterns (sudden spikes, requests at odd hours)

## Implementation Pattern

```typescript
// Example: rate limiting with Upstash Redis
import { Ratelimit } from '@upstash/ratelimit';
import { Redis } from '@upstash/redis';

const ratelimit = new Ratelimit({
  redis: Redis.fromEnv(),
  limiter: Ratelimit.slidingWindow(10, '1 m'), // 10 requests per minute
});

export async function POST(request: Request) {
  const ip = request.headers.get('x-forwarded-for') ?? '127.0.0.1';
  const { success } = await ratelimit.limit(ip);
  if (!success) {
    return new Response('Too many requests', { status: 429 });
  }
  // ... handle request
}
```

For *which* client identifier is safe to key a limit on in the first place — matching a
framework's `trust proxy`/`trustProxy` hop count to the real proxy chain before trusting
`X-Forwarded-For` or `req.ip` — see `secaudit:proxy-trust`.

## Sources

- https://cheatsheetseries.owasp.org/cheatsheets/Denial_of_Service_Cheat_Sheet.html -- rate limiting / resource exhaustion
- https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html -- throttling brute-force endpoints
- https://upstash.com/docs/redis/sdks/ratelimit-ts/overview -- @upstash/ratelimit sliding window
