import { checkExposures } from "./exposure";
import { analyzeHeaders } from "./headers";
import { scanBundlesAndSourceMaps } from "./leaks";
import { assertSafePublicUrl, safeFetch } from "./ssrf";
import { checkWebhooksAndAdminRoutes } from "./stripeAuthCheck";
import { probeSupabaseRls } from "./supabaseProbe";
import { CheckCategory, Finding, PlanTier, ScanOptions, ScanResult, Severity } from "./types";

const SEVERITY_RANK: Record<Severity, number> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  info: 1,
};

const SEVERITY_DEDUCTION: Record<Severity, number> = {
  critical: 30,
  high: 15,
  medium: 7,
  low: 3,
  info: 0,
};

export function calculateScoreAndGrade(findings: Finding[]): {
  score: number;
  grade: "A" | "B" | "C" | "D" | "F";
} {
  let score = 100;
  for (const f of findings) {
    score -= SEVERITY_DEDUCTION[f.severity];
  }
  const clamped = Math.max(0, Math.min(100, score));
  let grade: "A" | "B" | "C" | "D" | "F" = "F";
  if (clamped >= 90) grade = "A";
  else if (clamped >= 75) grade = "B";
  else if (clamped >= 60) grade = "C";
  else if (clamped >= 40) grade = "D";
  return { score: clamped, grade };
}

export async function runLiveScan(
  targetUrl: string,
  options: ScanOptions = {}
): Promise<ScanResult> {
  const started = Date.now();
  const tier: PlanTier = options.tier ?? "free";
  const allChecks: CheckCategory[] = options.checks?.length
    ? options.checks
    : ["headers", "leaks", "exposure", "supabase", "webhooks"];

  const normalizedUrl = (await assertSafePublicUrl(targetUrl)).toString();

  // Fetch main document + optional CORS reflection check in parallel
  const [homeRes, corsRes] = await Promise.all([
    safeFetch(normalizedUrl, { method: "GET", timeoutMs: 4500, maxBytes: 1024 * 1024 }),
    allChecks.includes("headers")
      ? safeFetch(normalizedUrl, {
          method: "HEAD",
          headers: { Origin: "https://evil-shipsafe-probe.example" },
          timeoutMs: 2500,
        }).catch(() => null)
      : Promise.resolve(null),
  ]);

  const finalUrl = homeRes.url;

  const [bundleOutput, exposureFindings, webhookFindings] = await Promise.all([
    allChecks.includes("leaks") || allChecks.includes("supabase")
      ? scanBundlesAndSourceMaps(finalUrl, homeRes.text)
      : Promise.resolve({ findings: [], bundlesScanned: 0, discoveredSupabase: null }),
    allChecks.includes("exposure") ? checkExposures(finalUrl) : Promise.resolve([]),
    allChecks.includes("webhooks") ? checkWebhooksAndAdminRoutes(finalUrl) : Promise.resolve([]),
  ]);

  const headerFindings = allChecks.includes("headers")
    ? analyzeHeaders({
        finalUrl,
        headers: homeRes.headers,
        corsProbeHeaders: corsRes?.headers,
      })
    : [];

  const supaUrl = options.supabaseUrl || bundleOutput.discoveredSupabase?.url;
  const supaKey = options.supabaseAnonKey || bundleOutput.discoveredSupabase?.anonKey;

  let supabaseFindings: Finding[] = [];
  if (allChecks.includes("supabase") && supaUrl && supaKey) {
    const supaRes = await probeSupabaseRls(supaUrl, supaKey);
    supabaseFindings = supaRes.findings;
  }

  const combined = [
    ...supabaseFindings,
    ...bundleOutput.findings,
    ...exposureFindings,
    ...webhookFindings,
    ...headerFindings,
  ].sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity]);

  const { score, grade } = calculateScoreAndGrade(combined);

  const includePrompts = options.includeRemediationPrompts !== false && tier !== "free";
  const sanitizedAll = combined.map((f) =>
    includePrompts ? f : { ...f, agentFixPrompt: "Upgrade to ShipSafe Pro ($49/mo) to unlock copy-paste Antigravity & Cursor auto-fix prompts." }
  );

  const visibleFindings = tier === "free" ? sanitizedAll.slice(0, 3) : sanitizedAll;
  const lockedCount = Math.max(0, sanitizedAll.length - visibleFindings.length);

  const critCount = combined.filter((f) => f.severity === "critical").length;
  const highCount = combined.filter((f) => f.severity === "high").length;

  const summary =
    combined.length === 0
      ? `Passed with score ${score}/100 (Grade ${grade}). No critical leaks or missing core protections detected.`
      : `Score ${score}/100 (Grade ${grade}) — found ${combined.length} issue(s) (${critCount} critical, ${highCount} high) across ${allChecks.join(", ")}.`;

  return {
    targetUrl: normalizedUrl,
    scannedAt: new Date().toISOString(),
    durationMs: Date.now() - started,
    score,
    grade,
    summary,
    findings: visibleFindings,
    totalFindings: combined.length,
    lockedCount,
    checksRun: allChecks,
    meta: {
      httpStatus: homeRes.status,
      finalUrl,
      bundlesScanned: bundleOutput.bundlesScanned,
      supabaseDetected: Boolean(supaUrl),
      tierApplied: tier,
    },
  };
}
