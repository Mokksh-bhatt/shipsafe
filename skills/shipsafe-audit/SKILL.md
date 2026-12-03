---
name: shipsafe-audit
description: >-
  Run a live external pre-launch security audit on a staging or production URL,
  map findings to repository files, apply targeted fixes, and re-verify live.
  Use before shipping an AI-built app, launching on Product Hunt, or handing
  off to a client.
---

# ShipSafe Pre-Launch Audit Workflow

Follow this closed-loop security check whenever the user asks to audit, scan,
or verify an app before launch:

1. **Determine the live URL**: Ask for or check `.env` / deployment config for
   the staging or production URL (`https://...`). Never scan localhost or
   private IPs.
2. **Run `scan_live_url`**: Call the ShipSafe MCP `scan_live_url` tool on the
   live URL.
   - If the user uses Supabase and the scan did not auto-detect it, call
     `check_supabase_rls` with their public `NEXT_PUBLIC_SUPABASE_URL` and
     `NEXT_PUBLIC_SUPABASE_ANON_KEY`.
3. **Prioritize and explain**: Group findings by severity (`critical` ->
   `high` -> `medium` -> `low`) in plain English:
   - Supabase anonymous RLS leaks (`critical`)
   - Exposed live Stripe/AWS/OpenAI/`service_role` keys (`critical`)
   - Exposed `.env` or `.git/config`, or unsigned Stripe webhooks (`critical`)
   - Missing security headers (`medium`/`low`)
4. **Fix in local repo**: Inspect the hinted files (`fileHints`), write the
   smallest clean fix (e.g., SQL `ENABLE ROW LEVEL SECURITY` migration, moving
   secrets to server routes, enforcing `stripe.webhooks.constructEvent`, or
   updating `next.config.ts` headers).
5. **Re-verify live**: After redeploying, call `verify_fix` on the fixed check
   categories (`headers`, `leaks`, `exposure`, `supabase`, `webhooks`) and
   optionally call `generate_audit_report` for client/team sign-off.
