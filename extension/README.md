# ShipSafe — AI Security & Pre-Launch Scanner

Pre-launch external security scanner and MCP companion for **Antigravity**, **Cursor**, **Windsurf**, and **VS Code**.

## Features

- **Scan Any Live URL (`ShipSafe: Scan Live URL`):** Runs a read-only pre-launch audit for leaked Stripe/OpenAI/AWS/Supabase `service_role` keys in client bundles, exposed `.env`/`.git` files, missing security headers, and anonymous Supabase RLS leaks.
- **One-Click MCP Setup (`ShipSafe: Copy MCP Setup Command`):** Copy ready-to-paste setup snippets for Antigravity (`agy plugin install https://github.com/Mokksh-bhatt/shipsafe`), Cursor/Windsurf, or Claude Code.
- **Secure API Key Storage (`ShipSafe: Set API Key`):** Stores your ShipSafe key in native IDE SecretStorage.

## Full Agent Guardrails (Plugin + PreToolUse Hook)

Install the full Antigravity plugin (MCP tools + deterministic local `PreToolUse` secret/DB guard + `/shipsafe-audit` skill):

```bash
agy plugin install https://github.com/Mokksh-bhatt/shipsafe
```

Get your free API key or upgrade to Pro/Agency at [https://shipsafe-sigma.vercel.app/dashboard](https://shipsafe-sigma.vercel.app/dashboard).
