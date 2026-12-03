import { NextRequest, NextResponse } from "next/server";
import { checkAndIncrementQuota, verifyApiKey } from "@/lib/auth";
import { createSignedReportToken } from "@/lib/report";
import { runLiveScan } from "@/lib/scanner";

const publicIpWindow = new Map<string, { count: number; resetAt: number }>();

function checkPublicIpRateLimit(ip: string): boolean {
  const now = Date.now();
  const entry = publicIpWindow.get(ip);
  if (!entry || now > entry.resetAt) {
    publicIpWindow.set(ip, { count: 1, resetAt: now + 15 * 60 * 1000 });
    return true;
  }
  if (entry.count >= 12) return false;
  entry.count += 1;
  return true;
}

export async function POST(req: NextRequest) {
  let body: {
    url?: string;
    supabaseUrl?: string;
    supabaseAnonKey?: string;
    agencyName?: string;
  };
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ error: "Invalid JSON request body." }, { status: 400 });
  }

  const targetUrl = body.url?.trim() || "";
  if (!targetUrl) {
    return NextResponse.json({ error: "Please enter a live URL to scan." }, { status: 400 });
  }

  const authHeader = req.headers.get("authorization");
  const rawKey = authHeader?.replace(/^Bearer\s+/i, "").trim();

  if (rawKey) {
    const keyInfo = verifyApiKey(rawKey);
    if (!keyInfo.valid) {
      return NextResponse.json({ error: keyInfo.error }, { status: 401 });
    }
    const quota = await checkAndIncrementQuota(keyInfo.keyId, keyInfo.tier);
    if (!quota.allowed) {
      return NextResponse.json(
        {
          error: `Quota reached (${quota.used}/${quota.limit} per ${quota.periodLabel}). Upgrade to Pro for unlimited scans.`,
        },
        { status: 429 }
      );
    }

    try {
      const scan = await runLiveScan(targetUrl, {
        tier: keyInfo.tier,
        supabaseUrl: body.supabaseUrl,
        supabaseAnonKey: body.supabaseAnonKey,
        includeRemediationPrompts: true,
      });

      const reportToken =
        keyInfo.tier !== "free"
          ? createSignedReportToken(
              scan,
              keyInfo.tier === "agency" ? body.agencyName : undefined
            )
          : null;

      return NextResponse.json({
        scan,
        reportUrl: reportToken ? `/report/${reportToken}` : null,
        quota,
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Scan failed.";
      return NextResponse.json({ error: msg }, { status: 400 });
    }
  }

  const clientIp =
    req.headers.get("x-forwarded-for")?.split(",")[0]?.trim() ||
    req.headers.get("x-real-ip") ||
    "unknown";

  if (!checkPublicIpRateLimit(clientIp)) {
    return NextResponse.json(
      { error: "Demo rate limit reached. Mint a free API key on /dashboard to continue." },
      { status: 429 }
    );
  }

  try {
    const scan = await runLiveScan(targetUrl, {
      tier: "free",
      supabaseUrl: body.supabaseUrl,
      supabaseAnonKey: body.supabaseAnonKey,
      includeRemediationPrompts: false,
    });
    return NextResponse.json({ scan, reportUrl: null });
  } catch (err) {
    const msg = err instanceof Error ? err.message : "Scan failed.";
    return NextResponse.json({ error: msg }, { status: 400 });
  }
}
