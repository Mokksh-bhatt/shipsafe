# ShipSafe Pre-Launch Security Guardrails

- Never prefix server secrets (`STRIPE_SECRET_KEY`, `SUPABASE_SERVICE_ROLE_KEY`,
  `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `AWS_SECRET_ACCESS_KEY`) with
  `NEXT_PUBLIC_` or `VITE_`.
- Always verify `stripe-signature` with `stripe.webhooks.constructEvent` in
  payment webhook handlers using the raw request body.
- Every user-owned Supabase table must have `ENABLE ROW LEVEL SECURITY` and
  explicit policies before shipping.
- Disable `productionBrowserSourceMaps` in production configs unless source maps
  are strictly gated from public download.
