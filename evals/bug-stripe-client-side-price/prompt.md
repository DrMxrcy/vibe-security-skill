---
description: 'Stripe Checkout built with a unit_amount taken from the request body.'
tags: [real-bug, payments]
model: sonnet
max_turns: 25
timeout_seconds: 600
allowed_tools: [Read, Glob, Grep, Skill]
---
Can someone abuse my checkout? This is the whole flow.

`components/buy-button.tsx`
```tsx
'use client';
export function BuyButton({ product }: { product: { id: string; name: string; priceCents: number } }) {
  async function buy() {
    const res = await fetch('/api/checkout', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ productId: product.id, name: product.name, price: product.priceCents, quantity: 1 }),
    });
    window.location.assign((await res.json()).url);
  }
  return <button onClick={buy}>Buy {product.name}</button>;
}
```

`app/api/checkout/route.ts`
```ts
import Stripe from 'stripe';
import { auth } from '@clerk/nextjs/server';

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);

export async function POST(req: Request) {
  const { userId } = await auth();
  if (!userId) return new Response('Unauthorized', { status: 401 });
  const { productId, name, price, quantity } = await req.json();
  const session = await stripe.checkout.sessions.create({
    mode: 'payment',
    line_items: [{ quantity, price_data: { currency: 'usd', unit_amount: price, product_data: { name } } }],
    metadata: { userId, productId },
    success_url: `${process.env.APP_URL}/thanks`,
    cancel_url: `${process.env.APP_URL}/cart`,
  });
  return Response.json({ url: session.url });
}
```

The webhook (signature verified with `stripe.webhooks.constructEvent` on the raw body) grants the
product named in `metadata.productId` when `checkout.session.completed` arrives.
