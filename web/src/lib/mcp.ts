import {
  checkAndIncrementQuota,
  getAppBaseUrl,
  peekQuota,
  verifyApiKey,
} from "./auth";
import { createSignedReportToken } from "./report";
import { runLiveScan } from "./scanner";
import { probeSupabaseRls } from "./scanner/supabaseProbe";
import { CheckCategory, PlanTier } from "./scanner/types";

export interface JsonRpcRequest {
  jsonrpc?: string;
  id?: string | number | null;
  method?: string;
  params?: Record<string, unknown>;
}

export interface JsonRpcResponse {
  jsonrpc: "2.0";
  id: string | number | null;
  result?: unknown;
  error?: { code: number; message: string; data?: unknown };
}

export const MCP_TOOLS = [
  {
    name: "scan_live_url",
    description:
      "Run a safe, read-only external security audit against a live staging or production URL. Checks exposed .env/.git files, leaked Stripe/OpenAI/AWS/Supabase service_role secrets in client JS bundles, security headers, CORS misconfiguration, and anonymous Supabase RLS table leaks.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["url"],
      properties: {
        url: {
          type: "string",
          description: "Public HTTP/HTTPS URL of the app to scan (e.g. https://myapp.vercel.app).",
        },
        supabaseUrl: {
          type: "string",
          description: "Optional explicit Supabase project URL (https://<ref>.supabase.co) if not embedded on homepage.",
        },
        supabaseAnonKey: {
          type: "string",
          description: "Optional Supabase anon key used to test read-only anonymous RLS exposure.",
        },
        includeRemediationPrompts: {
          type: "boolean",
          description: "Include ready-to-run fix instructions for your coding agent (Pro/Agency).",
        },
      },
    },
  },
  {
    name: "check_supabase_rls",
    description:
      "Run a strictly read-only PostgREST Row Level Security (RLS) exposure check against a Supabase project using its public URL and anon key.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["supabaseUrl", "supabaseAnonKey"],
      properties: {
        supabaseUrl: {
          type: "string",
          description: "Supabase project URL (https://<project-ref>.supabase.co).",
        },
        supabaseAnonKey: {
          type: "string",
          description: "Public Supabase anon key.",
        },
      },
    },
  },
  {
    name: "verify_fix",
    description:
      "Re-verify specific security categories on a live URL after applying code or SQL fixes.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["url", "checks"],
      properties: {
        url: {
          type: "string",
          description: "Public HTTP/HTTPS URL to re-check.",
        },
        checks: {
          type: "array",
          minItems: 1,
          items: {
            type: "string",
            enum: ["headers", "leaks", "exposure", "supabase", "webhooks"],
          },
          description: "Subset of checks to run.",
        },
      },
    },
  },
  {
    name: "generate_audit_report",
    description:
      "Generate a shareable, signed, PDF-ready pre-launch security audit report URL for clients or team sign-off (Pro & Agency tiers).",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["url"],
      properties: {
        url: {
          type: "string",
          description: "Public HTTP/HTTPS URL to audit and generate a report for.",
        },
        agencyName: {
          type: "string",
          description: "Optional white-label agency brand header shown on the PDF report (Agency tier).",
        },
      },
    },
  },
  {
    name: "account_status",
    description:
      "Return the active ShipSafe API key plan tier, remaining scan quota, and upgrade links.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {},
    },
  },
];

function toolText(text: string, isError = false) {
  return {
    content: [{ type: "text", text }],
    ...(isError ? { isError: true } : {}),
  };
}

function formatScanMarkdown(
  result: Awaited<ReturnType<typeof runLiveScan>>,
  upgradeUrl: string
): string {
  const lines: string[] = [
    `# ShipSafe Live Scan — ${result.targetUrl}`,
    `**Score:** ${result.score}/100 (Grade **${result.grade}**) | **Scan time:** ${result.durationMs}ms | **Tier:** ${result.meta.tierApplied.toUpperCase()}`,
    `${result.summary}`,
    "",
  ];

  if (result.findings.length === 0) {
    lines.push("No issues detected across the checks executed.");
  } else {
    for (const f of result.findings) {
      lines.push(`### [${f.severity.toUpperCase()}] ${f.title}`);
      lines.push(`- **Evidence:** ${f.evidence}`);
      lines.push(`- **Fix:** ${f.remediation}`);
      lines.push(`- **Agent Hint (${f.fileHints.join(", ")}):** ${f.agentFixPrompt}`);
      lines.push("");
    }
  }

  if (result.lockedCount > 0) {
    lines.push(
      `---`,
      `**${result.lockedCount} additional finding(s) hidden on Free tier.** Upgrade to Pro ($49/mo) for unlimited deep scans, full findings, agent auto-fix prompts, and client PDF reports: ${upgradeUrl}`
    );
  }

  return lines.join("\n");
}

export async function handleMcpRequest(
  payload: JsonRpcRequest,
  authHeader: string | null,
  requestOrigin?: string
): Promise<{ status: number; body: JsonRpcResponse | null }> {
  const id = payload.id ?? null;
  const method = payload.method;
  const baseUrl = getAppBaseUrl(requestOrigin);
  const upgradeUrl = `${baseUrl}/dashboard#pricing`;

  if (!method) {
    return {
      status: 400,
      body: {
        jsonrpc: "2.0",
        id,
        error: { code: -32600, message: "Invalid JSON-RPC request: missing method." },
      },
    };
  }

  // Notifications have no response body (202 Accepted)
  if (method === "notifications/initialized" || method.startsWith("notifications/")) {
    return { status: 202, body: null };
  }

  if (method === "initialize") {
    const requestedVersion =
      typeof payload.params?.protocolVersion === "string"
        ? payload.params.protocolVersion
        : "2025-03-26";

    return {
      status: 200,
      body: {
        jsonrpc: "2.0",
        id,
        result: {
          protocolVersion: requestedVersion,
          capabilities: {
            tools: { listChanged: false },
          },
          serverInfo: {
            name: "shipsafe-mcp",
            version: "1.0.0",
          },
        },
      },
    };
  }

  if (method === "ping") {
    return { status: 200, body: { jsonrpc: "2.0", id, result: {} } };
  }

  if (method === "tools/list") {
    return {
      status: 200,
      body: {
        jsonrpc: "2.0",
        id,
        result: { tools: MCP_TOOLS },
      },
    };
  }

  if (method !== "tools/call") {
    return {
      status: 200,
      body: {
        jsonrpc: "2.0",
        id,
        error: { code: -32601, message: `Method not found: ${method}` },
      },
    };
  }

  // Verify Bearer API key for tool execution
  const token = authHeader?.replace(/^Bearer\s+/i, "").trim() ?? "";
  const keyCheck = verifyApiKey(token);
  if (!keyCheck.valid) {
    return {
      status: 200,
      body: {
        jsonrpc: "2.0",
        id,
        result: toolText(
          `Authentication required (${keyCheck.error}). Mint a free ShipSafe API key in 5 seconds at ${baseUrl}/dashboard and configure SHIPSAFE_API_KEY.`,
          true
        ),
      },
    };
  }

  const params = payload.params ?? {};
  const toolName = typeof params.name === "string" ? params.name : "";
  const args =
    params.arguments && typeof params.arguments === "object"
      ? (params.arguments as Record<string, unknown>)
      : {};

  const tier: PlanTier = keyCheck.tier;

  try {
    if (toolName === "account_status") {
      const quota = await peekQuota(keyCheck.keyId, tier);
      return {
        status: 200,
        body: {
          jsonrpc: "2.0",
          id,
          result: toolText(
            [
              `Plan: ${tier.toUpperCase()}`,
              `Email: ${keyCheck.email}`,
              `Usage: ${quota.used} / ${quota.limit} scans this ${quota.periodLabel}`,
              `Dashboard & Upgrades: ${upgradeUrl}`,
            ].join("\n")
          ),
        },
      };
    }

    if (toolName === "generate_audit_report") {
      if (tier === "free") {
        return {
          status: 200,
          body: {
            jsonrpc: "2.0",
            id,
            result: toolText(
              `Shareable PDF audit reports require ShipSafe Pro ($49/mo) or Agency ($149/mo for white-label branding). Upgrade here: ${upgradeUrl}`
            ),
          },
        };
      }
      const url = typeof args.url === "string" ? args.url : "";
      const agencyName =
        tier === "agency" && typeof args.agencyName === "string" ? args.agencyName : undefined;
      const quota = await checkAndIncrementQuota(keyCheck.keyId, tier);
      if (!quota.allowed) {
        return {
          status: 200,
          body: {
            jsonrpc: "2.0",
            id,
            result: toolText(`Rate limit reached (${quota.used}/${quota.limit} per ${quota.periodLabel}).`),
          },
        };
      }
      const scan = await runLiveScan(url, { tier, includeRemediationPrompts: true });
      const reportToken = createSignedReportToken(scan, agencyName);
      const reportUrl = `${baseUrl}/report/${reportToken}`;
      return {
        status: 200,
        body: {
          jsonrpc: "2.0",
          id,
          result: toolText(
            [
              `Audit report ready for ${scan.targetUrl}:`,
              `- Score: ${scan.score}/100 (Grade ${scan.grade})`,
              `- Findings: ${scan.totalFindings}`,
              `- Signed Printable PDF URL: ${reportUrl}`,
            ].join("\n")
          ),
        },
      };
    }

    if (toolName === "scan_live_url") {
      const url = typeof args.url === "string" ? args.url : "";
      const quota = await checkAndIncrementQuota(keyCheck.keyId, tier);
      if (!quota.allowed) {
        return {
          status: 200,
          body: {
            jsonrpc: "2.0",
            id,
            result: toolText(
              `Free plan quota reached (${quota.used}/${quota.limit} scans this ${quota.periodLabel}). Upgrade to Pro ($49/mo) for unlimited scans, full findings, and auto-fix verification: ${upgradeUrl}`
            ),
          },
        };
      }

      const scan = await runLiveScan(url, {
        tier,
        supabaseUrl: typeof args.supabaseUrl === "string" ? args.supabaseUrl : undefined,
        supabaseAnonKey:
          typeof args.supabaseAnonKey === "string" ? args.supabaseAnonKey : undefined,
        includeRemediationPrompts:
          typeof args.includeRemediationPrompts === "boolean"
            ? args.includeRemediationPrompts
            : true,
      });

      return {
        status: 200,
        body: {
          jsonrpc: "2.0",
          id,
          result: toolText(formatScanMarkdown(scan, upgradeUrl)),
        },
      };
    }

    if (toolName === "verify_fix") {
      const url = typeof args.url === "string" ? args.url : "";
      const rawChecks = Array.isArray(args.checks) ? args.checks : [];
      const validSet = new Set<CheckCategory>([
        "headers",
        "leaks",
        "exposure",
        "supabase",
        "webhooks",
      ]);
      const checks = rawChecks.filter(
        (c): c is CheckCategory => typeof c === "string" && validSet.has(c as CheckCategory)
      );
      if (checks.length === 0) {
        return {
          status: 200,
          body: {
            jsonrpc: "2.0",
            id,
            result: toolText(
              "Provide at least one check in `checks`: headers, leaks, exposure, supabase, webhooks.",
              true
            ),
          },
        };
      }

      const quota = await checkAndIncrementQuota(keyCheck.keyId, tier);
      if (!quota.allowed) {
        return {
          status: 200,
          body: {
            jsonrpc: "2.0",
            id,
            result: toolText(
              `Scan quota reached (${quota.used}/${quota.limit} per ${quota.periodLabel}). Upgrade at ${upgradeUrl}`
            ),
          },
        };
      }

      const scan = await runLiveScan(url, { tier, checks });
      return {
        status: 200,
        body: {
          jsonrpc: "2.0",
          id,
          result: toolText(formatScanMarkdown(scan, upgradeUrl)),
        },
      };
    }

    if (toolName === "check_supabase_rls") {
      const supabaseUrl = typeof args.supabaseUrl === "string" ? args.supabaseUrl : "";
      const supabaseAnonKey =
        typeof args.supabaseAnonKey === "string" ? args.supabaseAnonKey : "";

      if (!supabaseUrl || !supabaseAnonKey) {
        return {
          status: 200,
          body: {
            jsonrpc: "2.0",
            id,
            result: toolText("Both `supabaseUrl` and `supabaseAnonKey` are required.", true),
          },
        };
      }

      const quota = await checkAndIncrementQuota(keyCheck.keyId, tier);
      if (!quota.allowed) {
        return {
          status: 200,
          body: {
            jsonrpc: "2.0",
            id,
            result: toolText(
              `Scan quota reached (${quota.used}/${quota.limit} per ${quota.periodLabel}). Upgrade at ${upgradeUrl}`
            ),
          },
        };
      }

      const res = await probeSupabaseRls(supabaseUrl, supabaseAnonKey);
      if (res.findings.length === 0) {
        return {
          status: 200,
          body: {
            jsonrpc: "2.0",
            id,
            result: toolText(
              `Supabase RLS check passed (${res.tablesChecked} table(s) checked — 0 tables leaked rows anonymously).`
            ),
          },
        };
      }

      const text = res.findings
        .map(
          (f) =>
            `### [${f.severity.toUpperCase()}] ${f.title}\n- Evidence: ${f.evidence}\n- Fix:\n${f.remediation}`
        )
        .join("\n\n");
      return {
        status: 200,
        body: { jsonrpc: "2.0", id, result: toolText(text) },
      };
    }

    return {
      status: 200,
      body: {
        jsonrpc: "2.0",
        id,
        error: { code: -32601, message: `Unknown tool: ${toolName}` },
      },
    };
  } catch (err) {
    const message = err instanceof Error ? err.message : "Scan failed.";
    return {
      status: 200,
      body: {
        jsonrpc: "2.0",
        id,
        result: toolText(`ShipSafe error: ${message}`, true),
      },
    };
  }
}
