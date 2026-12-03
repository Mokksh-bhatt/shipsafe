import { safeFetch } from "./ssrf";
import { Finding } from "./types";

function isHtmlLike(text: string, contentType: string): boolean {
  const ct = contentType.toLowerCase();
  if (ct.includes("text/html")) return true;
  const start = text.trimStart().slice(0, 80).toLowerCase();
  return start.startsWith("<!doctype html") || start.startsWith("<html");
}

function isJsonWithBody(text: string, contentType: string): boolean {
  if (isHtmlLike(text, contentType)) return false;
  const ct = contentType.toLowerCase();
  if (!ct.includes("application/json")) return false;
  try {
    const parsed = JSON.parse(text);
    return parsed !== null && typeof parsed === "object";
  } catch {
    return false;
  }
}

export async function checkWebhooksAndAdminRoutes(baseUrl: string): Promise<Finding[]> {
  const origin = new URL(baseUrl).origin;
  const findings: Finding[] = [];

  const probes = await Promise.allSettled([
    safeFetch(`${origin}/api/webhooks/stripe`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{}",
      timeoutMs: 2500,
      maxBytes: 16384,
    }),
    safeFetch(`${origin}/api/stripe/webhook`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{}",
      timeoutMs: 2500,
      maxBytes: 16384,
    }),
    safeFetch(`${origin}/api/admin`, {
      method: "GET",
      timeoutMs: 2500,
      maxBytes: 32768,
    }),
    safeFetch(`${origin}/api/users`, {
      method: "GET",
      timeoutMs: 2500,
      maxBytes: 32768,
    }),
  ]);

  const webhookRoutes = [
    { idx: 0, path: "/api/webhooks/stripe" },
    { idx: 1, path: "/api/stripe/webhook" },
  ];

  for (const { idx, path } of webhookRoutes) {
    const res = probes[idx];
    if (res.status !== "fulfilled" || res.value.status !== 200) continue;
    const ct = res.value.headers.get("content-type") || "";
    if (!isJsonWithBody(res.value.text, ct)) continue;

    findings.push({
      id: `wh-unsigned-${path.replace(/[^a-z0-9]/gi, "")}`,
      category: "webhooks",
      severity: "critical",
      title: `Stripe webhook accepts unsigned requests at ${path}`,
      summary:
        "Sending an empty POST without a `stripe-signature` header returned HTTP 200 JSON instead of rejecting with 400/401.",
      evidence: `POST ${origin}${path} (no stripe-signature) -> HTTP 200 application/json`,
      remediation:
        "Verify every Stripe webhook using `stripe.webhooks.constructEvent(rawBody, sig, process.env.STRIPE_WEBHOOK_SECRET)` and return HTTP 400 when verification fails.",
      agentFixPrompt: `Locate ${path} handler and enforce \`stripe.webhooks.constructEvent(rawBody, signature, process.env.STRIPE_WEBHOOK_SECRET)\`, returning HTTP 400 on missing or invalid signatures.`,
      fileHints: [`src/app${path}/route.ts`, `pages${path}.ts`],
    });
  }

  const protectedRoutes = [
    { idx: 2, path: "/api/admin", label: "Admin API" },
    { idx: 3, path: "/api/users", label: "Users API" },
  ];

  for (const { idx, path, label } of protectedRoutes) {
    const res = probes[idx];
    if (res.status !== "fulfilled" || res.value.status !== 200) continue;
    const ct = res.value.headers.get("content-type") || "";
    if (!isJsonWithBody(res.value.text, ct)) continue;

    findings.push({
      id: `auth-open-${path.replace(/[^a-z0-9]/gi, "")}`,
      category: "webhooks",
      severity: "critical",
      title: `${label} (${path}) returns JSON data without authentication`,
      summary: `Unauthenticated GET ${path} returned HTTP 200 JSON instead of 401/403.`,
      evidence: `GET ${origin}${path} (no Authorization/Cookie) -> HTTP 200 application/json`,
      remediation: "Enforce session/JWT verification at the top of the route handler and return 401/403 for unauthenticated callers.",
      agentFixPrompt: `Add server-side authentication and role checks to ${path} so unauthenticated requests receive HTTP 401.`,
      fileHints: [`src/app${path}/route.ts`, `pages${path}.ts`, "src/middleware.ts"],
    });
  }

  return findings;
}
