# ShipSafe — Pre-Launch Security & Leak Scanner

ShipSafe is an external, strictly non-destructive pre-launch security scanner for apps built with AI coding agents (Antigravity, Cursor, and Claude Code). It tests your deployed URL from the outside — catching mistakes static code checks often miss — and sends exact code/SQL fixes straight back to your agent.

## Quickstart

1. **Get your free API key** in 5 seconds at [https://shipsafe-sigma.vercel.app/dashboard](https://shipsafe-sigma.vercel.app/dashboard).
2. **Install the Antigravity plugin:**
   ```bash
   agy plugin install https://github.com/Mokksh-bhatt/shipsafe
   ```
3. **Enter `SHIPSAFE_API_KEY`** when prompted in Customizations or `/plugin`.
4. **Run a scan** right from chat:
   > "Scan https://my-staging-app.vercel.app before launch and fix any critical leaks."

## Included Tools (`shipsafe` MCP Server)

| Tool | Purpose |
| :--- | :--- |
| `scan_live_url` | Full read-only external audit: JS bundle secret leaks (Stripe, AWS, OpenAI, Anthropic, Supabase `service_role`), exposed `.env`/`.git`, security headers, CORS, unsigned webhook checks, and auto-detected Supabase RLS exposure. |
| `check_supabase_rls` | Direct anonymous PostgREST check to see which tables leak rows without login. |
| `verify_fix` | Re-test specific categories (`headers`, `leaks`, `exposure`, `supabase`, `webhooks`) after deploying a fix. |
| `generate_audit_report` | Create a signed, printable PDF security audit certificate (with optional agency white-label branding). |
| `account_status` | Check your current plan tier and remaining scan quota. |

## Bundled Skills, Agent & Guardrails

- `/shipsafe-audit` — Closed-loop live scan -> local fix -> re-verify workflow.
- `/shipsafe-fix-loop` — Playbook for Supabase RLS policies, secret removal, Stripe webhook signature checks, and Next.js headers.
- `@launch-security-reviewer` — Read-only reviewer combining live ShipSafe probes with repository inspection.
- `rules/AGENTS.md` — Always-on guardrails preventing accidental `NEXT_PUBLIC_` secret leaks or unsigned webhooks.

## Pricing

- **Free ($0/mo):** 3 live scans/month, top 3 findings per scan.
- **Pro ($49/mo):** Unlimited scans, all findings unlocked, IDE auto-fix prompts, printable PDF audit reports.
- **Agency ($149/mo):** Up to 15 client apps + white-label agency branding on client PDF reports.

## Safe & Non-Destructive Policy

- Read-only HTTP checks only (no brute force, no fuzzing, no mutating queries).
- SSRF guard blocks localhost, private RFC1918 subnets, link-local IPs, and cloud metadata endpoints.
- Support: [mokksh2@gmail.com](mailto:mokksh2@gmail.com) · Docs: [https://shipsafe-sigma.vercel.app/docs](https://shipsafe-sigma.vercel.app/docs)
