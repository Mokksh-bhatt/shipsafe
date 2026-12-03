import { safeFetch } from "./ssrf";
import { DiscoveredSupabase, Finding } from "./types";

interface SecretRule {
  id: string;
  severity: "critical" | "high" | "medium";
  title: string;
  regex: RegExp;
  remediation: string;
  agentFixPrompt: string;
  fileHints: string[];
}

const SECRET_RULES: SecretRule[] = [
  {
    id: "leak-stripe-live",
    severity: "critical",
    title: "Live Stripe secret or restricted key exposed in public bundle",
    regex: /\b(?:sk|rk)_live_[0-9a-zA-Z]{16,}\b/g,
    remediation: "Immediately rotate the Stripe key in the Stripe Dashboard and move Stripe API calls to server-side routes only.",
    agentFixPrompt:
      "Search the codebase for live Stripe keys (`sk_live_` / `rk_live_`), remove them from client code, read `process.env.STRIPE_SECRET_KEY` strictly inside server API routes, and remind the user to rotate the leaked key.",
    fileHints: ["src/**/*.ts", "src/**/*.tsx", ".env*"],
  },
  {
    id: "leak-aws-key",
    severity: "critical",
    title: "AWS Access Key ID exposed in client bundle",
    regex: /\bAKIA[0-9A-Z]{16}\b/g,
    remediation: "Revoke the IAM access key immediately and move AWS SDK calls behind authenticated server endpoints.",
    agentFixPrompt:
      "Locate `AKIA...` AWS credentials in client components or NEXT_PUBLIC_ env vars and move all AWS SDK usage into server-only modules.",
    fileHints: ["src/**/*.ts", "src/**/*.tsx", "next.config.*"],
  },
  {
    id: "leak-openai-key",
    severity: "critical",
    title: "OpenAI API key exposed in client bundle",
    regex: /\bsk-(?:proj-|svcacct-)[A-Za-z0-9_-]{20,}\b/g,
    remediation: "Revoke the OpenAI key and proxy all LLM calls through a server-side API route.",
    agentFixPrompt:
      "Remove the client-side OpenAI API key, route requests through `/api/ai`, and use `process.env.OPENAI_API_KEY` exclusively on the server.",
    fileHints: ["src/**/*.ts", "src/**/*.tsx"],
  },
  {
    id: "leak-anthropic-key",
    severity: "critical",
    title: "Anthropic API key exposed in client bundle",
    regex: /\bsk-ant-api03-[A-Za-z0-9_-]{20,}\b/g,
    remediation: "Revoke the Anthropic key and proxy all model calls through a server-side endpoint.",
    agentFixPrompt:
      "Move Anthropic SDK calls out of client components into a server API route using `process.env.ANTHROPIC_API_KEY`.",
    fileHints: ["src/**/*.ts", "src/**/*.tsx"],
  },
  {
    id: "leak-github-token",
    severity: "critical",
    title: "GitHub personal access token exposed in public assets",
    regex: /\b(?:ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})\b/g,
    remediation: "Revoke the GitHub token in Developer Settings and store credentials in server environment variables.",
    agentFixPrompt:
      "Remove hardcoded GitHub tokens from client bundles and route GitHub API calls through authenticated server endpoints.",
    fileHints: ["src/**/*.ts", "src/**/*.tsx"],
  },
  {
    id: "leak-private-pem",
    severity: "critical",
    title: "Private cryptographic key block exposed in client code",
    regex: /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/g,
    remediation: "Rotate the private key immediately and ensure PEM keys never enter client-bundled files.",
    agentFixPrompt:
      "Remove the private key material from any client-reachable file and load signing keys strictly from server environment variables.",
    fileHints: ["src/**/*.ts", "src/**/*.tsx", "public/**/*"],
  },
  {
    id: "leak-google-api-key",
    severity: "medium",
    title: "Google / Gemini API key embedded in public frontend bundle",
    regex: /\bAIza[0-9A-Za-z\-_]{35}\b/g,
    remediation: "If this is a Gemini or unrestricted GCP key, move it to the backend. If it is a public Maps/Firebase client key, enforce strict HTTP referrer + API restrictions in Google Cloud Console.",
    agentFixPrompt:
      "Check whether this `AIza...` key is used for Gemini or Firebase. Move Gemini calls to a server route (`process.env.GEMINI_API_KEY`), or verify HTTP referrer restrictions for public Firebase/Maps config.",
    fileHints: ["src/**/*.ts", "src/**/*.tsx", ".env*"],
  },
];

function redactSecret(secret: string): string {
  if (secret.length <= 12) return `${secret.slice(0, 4)}***`;
  return `${secret.slice(0, 8)}...${secret.slice(-4)}`;
}

function decodeJwtPayload(jwt: string): Record<string, unknown> | null {
  const parts = jwt.split(".");
  if (parts.length !== 3) return null;
  try {
    const json = Buffer.from(parts[1], "base64url").toString("utf8");
    const parsed = JSON.parse(json);
    return parsed && typeof parsed === "object" ? (parsed as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

export function scanTextForSecrets(
  text: string,
  sourceLabel: string
): { findings: Finding[]; supabaseKeys: Array<{ token: string; source: string }>; supabaseUrls: string[] } {
  const findings: Finding[] = [];
  const seenIds = new Set<string>();
  const supabaseKeys: Array<{ token: string; source: string }> = [];

  for (const rule of SECRET_RULES) {
    rule.regex.lastIndex = 0;
    const match = rule.regex.exec(text);
    if (match && !seenIds.has(rule.id)) {
      seenIds.add(rule.id);
      findings.push({
        id: rule.id,
        category: "leaks",
        severity: rule.severity,
        title: rule.title,
        summary: `Matched sensitive token pattern in ${sourceLabel}.`,
        evidence: `${redactSecret(match[0])} found in ${sourceLabel}`,
        remediation: rule.remediation,
        agentFixPrompt: rule.agentFixPrompt,
        fileHints: rule.fileHints,
      });
    }
  }

  // Inspect JWTs specifically so Supabase service_role is CRITICAL, while normal anon JWT is NOT flagged as a secret leak.
  const jwtRegex = /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g;
  let jwtMatch: RegExpExecArray | null;
  let jwtChecks = 0;
  while ((jwtMatch = jwtRegex.exec(text)) !== null && jwtChecks < 25) {
    jwtChecks += 1;
    const token = jwtMatch[0];
    const payload = decodeJwtPayload(token);
    if (!payload) continue;

    if (payload.role === "service_role" && !seenIds.has("leak-supabase-service-role")) {
      seenIds.add("leak-supabase-service-role");
      findings.push({
        id: "leak-supabase-service-role",
        category: "leaks",
        severity: "critical",
        title: "Supabase service_role key exposed in public client bundle",
        summary:
          "A Supabase JWT with `role: service_role` was found in frontend assets. This bypasses all Row Level Security (RLS) policies and grants full database admin access.",
        evidence: `JWT (${redactSecret(token)}) decoded role="service_role" in ${sourceLabel}`,
        remediation:
          "Rotate the Supabase service_role key immediately and never expose it via NEXT_PUBLIC_ or Vite client bundles. Use the anon key on the client with strict RLS.",
        agentFixPrompt:
          "Search the repository for `SUPABASE_SERVICE_ROLE_KEY` or `service_role` in client components/NEXT_PUBLIC vars. Replace client usage with the anon key and move admin queries to server API routes.",
        fileHints: ["src/lib/supabase*.ts", ".env*", "next.config.*"],
      });
    } else if (payload.role === "anon" && payload.iss === "supabase") {
      supabaseKeys.push({ token, source: sourceLabel });
    }
  }

  const urlRegex = /https:\/\/[a-z0-9]{15,30}\.supabase\.co\b/gi;
  const supabaseUrls = Array.from(new Set(text.match(urlRegex) ?? []));

  return { findings, supabaseKeys, supabaseUrls };
}

export function extractSameOriginScriptUrls(html: string, baseUrl: string): string[] {
  const origin = new URL(baseUrl).origin;
  const urls = new Set<string>();
  const scriptRegex = /<script\b[^>]*\bsrc=["']([^"']+)["'][^>]*>/gi;
  let match: RegExpExecArray | null;
  while ((match = scriptRegex.exec(html)) !== null) {
    try {
      const resolved = new URL(match[1], baseUrl);
      if (resolved.origin === origin && /\.(?:js|mjs)(?:\?|$)/i.test(resolved.pathname)) {
        urls.add(resolved.toString());
      }
    } catch {
      // ignore malformed URLs
    }
  }
  return Array.from(urls).slice(0, 6);
}

export interface BundleScanOutput {
  findings: Finding[];
  bundlesScanned: number;
  discoveredSupabase: DiscoveredSupabase | null;
}

export async function scanBundlesAndSourceMaps(
  baseUrl: string,
  html: string
): Promise<BundleScanOutput> {
  const findings: Finding[] = [];
  const seenIds = new Set<string>();
  const allSupabaseUrls = new Set<string>();
  let firstAnonKey: { token: string; source: string } | null = null;

  const htmlScan = scanTextForSecrets(html, "HTML document");
  for (const f of htmlScan.findings) {
    if (!seenIds.has(f.id)) {
      seenIds.add(f.id);
      findings.push(f);
    }
  }
  htmlScan.supabaseUrls.forEach((u) => allSupabaseUrls.add(u));
  if (htmlScan.supabaseKeys[0]) firstAnonKey = htmlScan.supabaseKeys[0];

  const scriptUrls = extractSameOriginScriptUrls(html, baseUrl);
  const bundleResults = await Promise.allSettled(
    scriptUrls.map((scriptUrl) =>
      safeFetch(scriptUrl, { method: "GET", timeoutMs: 4000, maxBytes: 1024 * 1024 })
    )
  );

  let bundlesScanned = 0;
  const sourceMapCandidates: Array<{ mapUrl: string; scriptName: string }> = [];

  for (let i = 0; i < bundleResults.length; i += 1) {
    const res = bundleResults[i];
    if (res.status !== "fulfilled" || res.value.status >= 400) continue;
    bundlesScanned += 1;
    const scriptUrl = scriptUrls[i];
    const shortName = new URL(scriptUrl).pathname.split("/").pop() || scriptUrl;
    const body = res.value.text;

    const secretScan = scanTextForSecrets(body, `JS bundle (${shortName})`);
    for (const f of secretScan.findings) {
      if (!seenIds.has(f.id)) {
        seenIds.add(f.id);
        findings.push(f);
      }
    }
    secretScan.supabaseUrls.forEach((u) => allSupabaseUrls.add(u));
    if (!firstAnonKey && secretScan.supabaseKeys[0]) {
      firstAnonKey = secretScan.supabaseKeys[0];
    }

    const mapMatch = body.match(/\/\/# sourceMappingURL=([^\s'"]+)/);
    if (mapMatch?.[1] && !mapMatch[1].startsWith("data:")) {
      try {
        const mapUrl = new URL(mapMatch[1], scriptUrl).toString();
        if (new URL(mapUrl).origin === new URL(baseUrl).origin) {
          sourceMapCandidates.push({ mapUrl, scriptName: shortName });
        }
      } catch {
        // ignore invalid map url
      }
    }
  }

  // Verify up to 2 source maps via HEAD so we only report maps actually exposed at 200
  const mapChecks = await Promise.allSettled(
    sourceMapCandidates.slice(0, 2).map(async ({ mapUrl, scriptName }) => {
      const head = await safeFetch(mapUrl, { method: "HEAD", timeoutMs: 2500 });
      return { mapUrl, scriptName, status: head.status, contentType: head.headers.get("content-type") || "" };
    })
  );

  for (const check of mapChecks) {
    if (
      check.status === "fulfilled" &&
      check.value.status === 200 &&
      !check.value.contentType.includes("text/html") &&
      !seenIds.has("leak-source-maps")
    ) {
      seenIds.add("leak-source-maps");
      findings.push({
        id: "leak-source-maps",
        category: "leaks",
        severity: "medium",
        title: "Production JavaScript source maps are publicly accessible",
        summary: "Browser source maps (.js.map) allow anyone to reconstruct your original unminified TypeScript/React client source code.",
        evidence: `HTTP 200 on ${check.value.mapUrl} (referenced by ${check.value.scriptName})`,
        remediation: "Disable public `productionBrowserSourceMaps` in production or restrict `.map` access to Sentry/error-tracking upload only.",
        agentFixPrompt:
          "Set `productionBrowserSourceMaps: false` in next.config.ts (or `build.sourcemap: false` in vite.config) so source maps are not deployed publicly.",
        fileHints: ["next.config.ts", "vite.config.ts", "vite.config.js"],
      });
    }
  }

  const firstUrl = Array.from(allSupabaseUrls)[0];
  const discoveredSupabase: DiscoveredSupabase | null =
    firstUrl && firstAnonKey
      ? { url: firstUrl, anonKey: firstAnonKey.token, source: firstAnonKey.source }
      : null;

  return { findings, bundlesScanned, discoveredSupabase };
}
