import { safeFetch } from "./ssrf";
import { Finding } from "./types";

function looksLikeHtmlFallback(text: string, contentType: string): boolean {
  const ct = contentType.toLowerCase();
  if (ct.includes("text/html")) return true;
  const trimmed = text.trimStart().slice(0, 120).toLowerCase();
  return (
    trimmed.startsWith("<!doctype html") ||
    trimmed.startsWith("<html") ||
    trimmed.startsWith("<!--")
  );
}

export async function checkExposures(baseUrl: string): Promise<Finding[]> {
  const origin = new URL(baseUrl).origin;
  const findings: Finding[] = [];

  const probes = await Promise.allSettled([
    safeFetch(`${origin}/.env`, { timeoutMs: 2500, maxBytes: 16384 }),
    safeFetch(`${origin}/.env.local`, { timeoutMs: 2500, maxBytes: 16384 }),
    safeFetch(`${origin}/.git/config`, { timeoutMs: 2500, maxBytes: 16384 }),
    safeFetch(`${origin}/api/debug`, { timeoutMs: 2500, maxBytes: 32768 }),
    safeFetch(`${origin}/robots.txt`, { timeoutMs: 2500, maxBytes: 32768 }),
  ]);

  const envTargets = [
    { idx: 0, path: "/.env" },
    { idx: 1, path: "/.env.local" },
  ];

  for (const { idx, path } of envTargets) {
    const res = probes[idx];
    if (res.status !== "fulfilled" || res.value.status !== 200) continue;
    const ct = res.value.headers.get("content-type") || "";
    const text = res.value.text;
    if (looksLikeHtmlFallback(text, ct)) continue;
    if (/^[A-Z0-9_]{2,40}\s*=\s*.+/m.test(text)) {
      findings.push({
        id: `exp-env-${path.replace(/[^a-z0-9]/gi, "")}`,
        category: "exposure",
        severity: "critical",
        title: `Environment file publicly exposed at ${path}`,
        summary: "Your server returned plaintext environment variables (`KEY=VALUE`) from a public web route.",
        evidence: `HTTP 200 on ${origin}${path} (${text.length} bytes, non-HTML)`,
        remediation: `Block public web access to ${path} immediately and rotate every secret stored in it.`,
        agentFixPrompt: `Ensure ${path} is not inside public/ and add rewrite/deny rules so dot-files return 404.`,
        fileHints: ["public/", "vercel.json", "next.config.ts"],
      });
    }
  }

  const gitRes = probes[2];
  if (gitRes.status === "fulfilled" && gitRes.value.status === 200) {
    const ct = gitRes.value.headers.get("content-type") || "";
    const text = gitRes.value.text;
    if (!looksLikeHtmlFallback(text, ct) && /\[core\]/i.test(text)) {
      findings.push({
        id: "exp-git-config",
        category: "exposure",
        severity: "critical",
        title: "Git repository metadata exposed at /.git/config",
        summary: "An exposed `.git` directory allows attackers to reconstruct your entire source tree and commit history.",
        evidence: `HTTP 200 on ${origin}/.git/config containing [core]`,
        remediation: "Deny HTTP access to `/.git` at your web server, CDN, or reverse proxy.",
        agentFixPrompt: "Configure hosting rules to block all requests matching `/.git/**` with HTTP 404.",
        fileHints: ["vercel.json", "nginx.conf"],
      });
    }
  }

  const debugRes = probes[3];
  if (debugRes.status === "fulfilled" && debugRes.value.status === 200) {
    const ct = debugRes.value.headers.get("content-type") || "";
    const text = debugRes.value.text;
    if (
      !looksLikeHtmlFallback(text, ct) &&
      ct.toLowerCase().includes("application/json") &&
      /(env|process|secret|database|headers|config|debug)/i.test(text)
    ) {
      findings.push({
        id: "exp-api-debug",
        category: "exposure",
        severity: "high",
        title: "Unauthenticated debug endpoint active at /api/debug",
        summary: "The `/api/debug` endpoint responded with HTTP 200 JSON containing internal diagnostics.",
        evidence: `HTTP 200 application/json on ${origin}/api/debug`,
        remediation: "Delete `/api/debug` before launch or gate it strictly behind admin authentication.",
        agentFixPrompt: "Locate `/api/debug` route handler and either remove it for production or enforce admin auth.",
        fileHints: ["src/app/api/debug/route.ts", "pages/api/debug.ts"],
      });
    }
  }

  const robotsRes = probes[4];
  if (robotsRes.status === "fulfilled" && robotsRes.value.status === 200) {
    const ct = robotsRes.value.headers.get("content-type") || "";
    const text = robotsRes.value.text;
    if (!looksLikeHtmlFallback(text, ct)) {
      const sensitivePaths = text
        .split(/\r?\n/)
        .map((line) => line.trim())
        .filter((line) => /^disallow:/i.test(line))
        .map((line) => line.replace(/^disallow:\s*/i, "").trim())
        .filter((p) => /\/(admin|internal|debug|private|billing|staging|secret)/i.test(p));

      if (sensitivePaths.length > 0) {
        findings.push({
          id: "exp-robots-sensitive-paths",
          category: "exposure",
          severity: "info",
          title: "robots.txt lists sensitive internal routes",
          summary: "Disallowing routes in robots.txt advertises their existence to attackers unless they are protected by real auth.",
          evidence: `Sensitive Disallow entries: ${sensitivePaths.slice(0, 5).join(", ")}`,
          remediation: "Verify every disallowed admin/internal path enforces server-side auth, not just obscurity.",
          agentFixPrompt: `Audit authentication checks on routes listed in robots.txt: ${sensitivePaths.slice(0, 5).join(", ")}.`,
          fileHints: ["public/robots.txt", "src/app/robots.ts", "src/middleware.ts"],
        });
      }
    }
  }

  return findings;
}
