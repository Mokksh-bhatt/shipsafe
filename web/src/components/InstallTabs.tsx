"use client";

import { useState } from "react";
import { Check, Copy } from "lucide-react";

type ClientTab = "antigravity" | "openvsx" | "cursor" | "claude";

export function InstallTabs({
  mcpUrl,
  apiKeyPlaceholder = "YOUR_SHIPSAFE_API_KEY",
}: {
  mcpUrl: string;
  apiKeyPlaceholder?: string;
}) {
  const [tab, setTab] = useState<ClientTab>("antigravity");
  const [copied, setCopied] = useState(false);

  const snippets: Record<ClientTab, { label: string; note: string; code: string }> = {
    antigravity: {
      label: "Antigravity",
      note: "Install via Antigravity CLI (bundles MCP + local PreToolUse safety hook), then paste your ShipSafe API key when prompted:",
      code: `agy plugin install https://github.com/Mokksh-bhatt/shipsafe`,
    },
    openvsx: {
      label: "Open VSX (IDE)",
      note: "Search 'shipsafe-guard' in the Antigravity IDE Extensions panel (Open VSX), or install via CLI:",
      code: `agy --install-extension 67labs.shipsafe-guard`,
    },
    cursor: {
      label: "Cursor / Windsurf",
      note: "Add to ~/.cursor/mcp.json or ~/.codeium/windsurf/mcp_config.json (works identically with your ShipSafe key):",
      code: JSON.stringify(
        {
          mcpServers: {
            shipsafe: {
              url: mcpUrl,
              headers: {
                Authorization: `Bearer ${apiKeyPlaceholder}`,
              },
            },
          },
        },
        null,
        2
      ),
    },
    claude: {
      label: "Claude Code",
      note: "One-command setup in Claude Code CLI:",
      code: `claude mcp add --transport http shipsafe ${mcpUrl} --header "Authorization: Bearer ${apiKeyPlaceholder}"`,
    },
  };

  function copyCode() {
    navigator.clipboard.writeText(snippets[tab].code);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  }

  return (
    <div className="glass-card rounded-2xl p-5 sm:p-6">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-white/10 pb-3">
        <div className="flex flex-wrap gap-2">
          {(["antigravity", "openvsx", "cursor", "claude"] as ClientTab[]).map((key) => (
            <button
              key={key}
              type="button"
              onClick={() => setTab(key)}
              className={`rounded-lg px-3.5 py-1.5 text-xs font-semibold transition-colors cursor-pointer ${
                tab === key
                  ? "bg-emerald-500 text-slate-950"
                  : "bg-slate-900/80 text-slate-300 hover:text-white"
              }`}
            >
              {snippets[key].label}
            </button>
          ))}
        </div>
        <button
          type="button"
          onClick={copyCode}
          className="inline-flex items-center gap-1.5 rounded-lg border border-white/15 bg-slate-900/70 px-3 py-1.5 text-xs text-slate-200 hover:border-emerald-400/50 transition-colors cursor-pointer"
        >
          {copied ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
          {copied ? "Copied" : "Copy"}
        </button>
      </div>

      <p className="mt-3 text-xs text-slate-400">{snippets[tab].note}</p>
      <pre className="mt-2.5 overflow-x-auto rounded-xl border border-white/10 bg-slate-950/90 p-4 font-mono text-xs leading-relaxed text-emerald-200">
        {snippets[tab].code}
      </pre>
    </div>
  );
}
