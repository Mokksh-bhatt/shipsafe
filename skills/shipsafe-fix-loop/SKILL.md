---
name: shipsafe-fix-loop
description: >-
  Apply targeted fixes for Supabase RLS leaks, client-bundle API key leaks,
  unsigned Stripe webhooks, and missing Next.js/Vite security headers, then
  re-verify via ShipSafe. Use when fixing ShipSafe findings.
---

# ShipSafe Remediation Patterns

Use these exact, minimal patterns when fixing findings returned by ShipSafe:

## 1. Open Supabase Table (Missing RLS)
Create a new SQL migration enabling Row Level Security and adding explicit
owner-only policies:
```sql
ALTER TABLE public."<table_name>" ENABLE ROW LEVEL SECURITY;

CREATE POLICY "Users can read own rows"
  ON public."<table_name>"
  FOR SELECT
  USING (auth.uid() = user_id);
```
Never keep `SUPABASE_SERVICE_ROLE_KEY` in `NEXT_PUBLIC_*` or `VITE_*` client
environment variables.

## 2. Leaked Secret in Client JS Bundle
- Move any `sk_live_`, `rk_live_`, `AKIA`, `sk-proj-`, or `sk-ant-` usage out of
  client components (`"use client"`) into server routes (`src/app/api/**/route.ts`).
- Remind the user to **rotate the exposed key** immediately in the vendor dashboard.

## 3. Unsigned Stripe Webhook
Verify `stripe-signature` using the raw request text before handling events:
```ts
const rawBody = await req.text();
const sig = req.headers.get("stripe-signature");
const event = stripe.webhooks.constructEvent(rawBody, sig!, process.env.STRIPE_WEBHOOK_SECRET!);
```

## 4. Missing Security Headers (`next.config.ts`)
Set `poweredByHeader: false` and add `Strict-Transport-Security`,
`X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`,
`X-Frame-Options: DENY`, and `Content-Security-Policy` headers.

## 5. Re-Verify
Once deployed, run ShipSafe `verify_fix` to confirm the finding clears.
