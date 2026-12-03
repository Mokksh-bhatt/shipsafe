import { Finding } from "./types";

export interface HeaderInput {
  finalUrl: string;
  headers: Headers | Record<string, string | string[] | undefined>;
  corsProbeHeaders?: Headers | Record<string, string | undefined>;
}

function getHeader(
  headers: Headers | Record<string, string | string[] | undefined>,
  name: string
): string | null {
  if (headers instanceof Headers) {
    return headers.get(name);
  }
  const target = name.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === target && v !== undefined) {
      return Array.isArray(v) ? v.join(", ") : v;
    }
  }
  return null;
}

function getSetCookies(
  headers: Headers | Record<string, string | string[] | undefined>
): string[] {
  if (headers instanceof Headers) {
    const anyHeaders = headers as Headers & { getSetCookie?: () => string[] };
    if (typeof anyHeaders.getSetCookie === "function") {
      return anyHeaders.getSetCookie();
    }
    const raw = headers.get("set-cookie");
    return raw ? [raw] : [];
  }
  const v = headers["set-cookie"] ?? headers["Set-Cookie"];
  if (!v) return [];
  return Array.isArray(v) ? v : [v];
}

export function analyzeHeaders({ finalUrl, headers, corsProbeHeaders }: HeaderInput): Finding[] {
  const findings: Finding[] = [];
  const isHttps = finalUrl.startsWith("https://");

  if (!isHttps) {
    findings.push({
      id: "hdr-no-https",
      category: "headers",
      severity: "high",
      title: "Site did not redirect to HTTPS",
      summary: "Final response URL is served over plain HTTP instead of HTTPS.",
      evidence: `Final URL: ${finalUrl}`,
      remediation: "Enforce automatic HTTP -> HTTPS redirects at your host/CDN edge.",
      agentFixPrompt:
        "Configure hosting/edge rules so all HTTP traffic permanently redirects (301/308) to HTTPS.",
      fileHints: ["next.config.ts", "vercel.json", "middleware.ts"],
    });
  }

  const hsts = getHeader(headers, "strict-transport-security");
  if (isHttps && !hsts) {
    findings.push({
      id: "hdr-missing-hsts",
      category: "headers",
      severity: "medium",
      title: "Missing Strict-Transport-Security (HSTS) header",
      summary: "Browsers are not instructed to enforce HTTPS-only connections for future visits.",
      evidence: "Strict-Transport-Security header not present on response.",
      remediation: "Add `Strict-Transport-Security: max-age=31536000; includeSubDomains` to all responses.",
      agentFixPrompt:
        "Add a global response header in next.config.ts (or middleware.ts) setting Strict-Transport-Security to `max-age=31536000; includeSubDomains`.",
      fileHints: ["next.config.ts", "vercel.json", "src/middleware.ts"],
    });
  }

  const csp = getHeader(headers, "content-security-policy");
  if (!csp) {
    findings.push({
      id: "hdr-missing-csp",
      category: "headers",
      severity: "medium",
      title: "Missing Content-Security-Policy (CSP) header",
      summary: "No Content-Security-Policy header restricts inline scripts or unauthorized third-party origins.",
      evidence: "Content-Security-Policy header not found.",
      remediation: "Define a strict Content-Security-Policy header (at minimum restricting script-src, object-src 'none', and frame-ancestors 'none').",
      agentFixPrompt:
        "Add a Content-Security-Policy response header in next.config.ts or middleware.ts allowing only trusted origins and setting `object-src 'none'; frame-ancestors 'none'`.",
      fileHints: ["next.config.ts", "src/middleware.ts"],
    });
  }

  const xfo = getHeader(headers, "x-frame-options");
  const hasFrameAncestors = Boolean(csp && /frame-ancestors/i.test(csp));
  if (!xfo && !hasFrameAncestors) {
    findings.push({
      id: "hdr-clickjacking",
      category: "headers",
      severity: "medium",
      title: "Missing clickjacking protection (X-Frame-Options / frame-ancestors)",
      summary: "Pages may be embeddable inside third-party iframes for clickjacking attacks.",
      evidence: "Neither X-Frame-Options nor CSP frame-ancestors was set.",
      remediation: "Set `X-Frame-Options: DENY` (or `SAMEORIGIN`) and CSP `frame-ancestors 'none'`.",
      agentFixPrompt:
        "Add `X-Frame-Options: DENY` to global security headers in next.config.ts unless your app intentionally embeds inside an iframe (like Monday/Shopify).",
      fileHints: ["next.config.ts", "vercel.json"],
    });
  }

  const xcto = getHeader(headers, "x-content-type-options");
  if (!xcto || xcto.toLowerCase() !== "nosniff") {
    findings.push({
      id: "hdr-missing-nosniff",
      category: "headers",
      severity: "low",
      title: "Missing X-Content-Type-Options: nosniff",
      summary: "MIME type sniffing is not explicitly disabled for downloaded assets.",
      evidence: `X-Content-Type-Options: ${xcto ?? "(missing)"}`,
      remediation: "Set `X-Content-Type-Options: nosniff` on all HTTP responses.",
      agentFixPrompt:
        "Add `X-Content-Type-Options: nosniff` to global headers in next.config.ts.",
      fileHints: ["next.config.ts", "vercel.json"],
    });
  }

  const refPolicy = getHeader(headers, "referrer-policy");
  if (!refPolicy) {
    findings.push({
      id: "hdr-missing-referrer-policy",
      category: "headers",
      severity: "low",
      title: "Missing Referrer-Policy header",
      summary: "Full URLs (potentially with query tokens) may leak via Referer headers when navigating externally.",
      evidence: "Referrer-Policy header not present.",
      remediation: "Set `Referrer-Policy: strict-origin-when-cross-origin`.",
      agentFixPrompt:
        "Add `Referrer-Policy: strict-origin-when-cross-origin` to global headers in next.config.ts.",
      fileHints: ["next.config.ts", "vercel.json"],
    });
  }

  const poweredBy = getHeader(headers, "x-powered-by");
  if (poweredBy) {
    findings.push({
      id: "hdr-powered-by-leak",
      category: "headers",
      severity: "info",
      title: "Framework version disclosed via X-Powered-By",
      summary: "Server advertises underlying framework details to automated scanners.",
      evidence: `X-Powered-By: ${poweredBy}`,
      remediation: "Disable `X-Powered-By` (in Next.js, set `poweredByHeader: false` in next.config.ts).",
      agentFixPrompt: "Set `poweredByHeader: false` in next.config.ts.",
      fileHints: ["next.config.ts"],
    });
  }

  const cookies = getSetCookies(headers);
  for (const cookie of cookies) {
    const cookieName = cookie.split("=")[0]?.trim() || "cookie";
    const missingFlags: string[] = [];
    if (!/;\s*httponly/i.test(cookie)) missingFlags.push("HttpOnly");
    if (isHttps && !/;\s*secure/i.test(cookie)) missingFlags.push("Secure");
    if (!/;\s*samesite=/i.test(cookie)) missingFlags.push("SameSite");

    if (missingFlags.length > 0 && /session|auth|token|sid|jwt/i.test(cookieName)) {
      findings.push({
        id: `hdr-cookie-${cookieName.toLowerCase().replace(/[^a-z0-9]/g, "")}`,
        category: "headers",
        severity: "high",
        title: `Session cookie "${cookieName}" missing security flags`,
        summary: `Sensitive cookie is missing: ${missingFlags.join(", ")}.`,
        evidence: `Set-Cookie: ${cookieName}=... (missing ${missingFlags.join(", ")})`,
        remediation: "Ensure all authentication/session cookies include HttpOnly, Secure, and SameSite=Lax (or Strict).",
        agentFixPrompt: `Update cookie serialization for "${cookieName}" to set httpOnly: true, secure: true, and sameSite: "lax".`,
        fileHints: ["src/lib/auth.ts", "src/app/api/**/*.ts", "src/middleware.ts"],
      });
    }
  }

  const corsSource = corsProbeHeaders ?? headers;
  const acao = getHeader(corsSource, "access-control-allow-origin");
  const acac = getHeader(corsSource, "access-control-allow-credentials");
  if (
    acac?.toLowerCase() === "true" &&
    (acao === "*" || acao === "https://evil-shipsafe-probe.example")
  ) {
    findings.push({
      id: "hdr-cors-reflected-creds",
      category: "headers",
      severity: "high",
      title: "Overly permissive CORS with credentials enabled",
      summary: "Server allows untrusted origins or wildcard origins while Access-Control-Allow-Credentials is true.",
      evidence: `Access-Control-Allow-Origin: ${acao}, Access-Control-Allow-Credentials: ${acac}`,
      remediation: "Validate Origin against an explicit allowlist before echoing Access-Control-Allow-Origin.",
      agentFixPrompt:
        "Replace dynamic/wildcard CORS origin reflection with a strict allowlist check before setting Access-Control-Allow-Origin and Access-Control-Allow-Credentials.",
      fileHints: ["next.config.ts", "src/middleware.ts", "src/app/api/**/*.ts"],
    });
  }

  return findings;
}
