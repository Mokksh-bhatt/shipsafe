import crypto from "node:crypto";
import zlib from "node:zlib";
import { getSigningSecret } from "./auth";
import { Finding, ScanResult } from "./scanner/types";

export interface ReportPayload {
  v: 1;
  targetUrl: string;
  scannedAt: string;
  durationMs: number;
  score: number;
  grade: "A" | "B" | "C" | "D" | "F";
  summary: string;
  checksRun: string[];
  agencyBrand?: string;
  findings: Array<
    Pick<
      Finding,
      "id" | "category" | "severity" | "title" | "summary" | "evidence" | "remediation"
    >
  >;
}

function signTokenBody(body: string): string {
  return crypto
    .createHmac("sha256", getSigningSecret())
    .update(`report:${body}`)
    .digest("base64url");
}

export function createSignedReportToken(
  scan: ScanResult,
  agencyBrand?: string
): string {
  const compact: ReportPayload = {
    v: 1,
    targetUrl: scan.targetUrl,
    scannedAt: scan.scannedAt,
    durationMs: scan.durationMs,
    score: scan.score,
    grade: scan.grade,
    summary: scan.summary,
    checksRun: scan.checksRun,
    agencyBrand: agencyBrand?.trim() ? agencyBrand.trim().slice(0, 60) : undefined,
    findings: scan.findings.slice(0, 20).map((f) => ({
      id: f.id,
      category: f.category,
      severity: f.severity,
      title: f.title,
      summary: f.summary.slice(0, 260),
      evidence: f.evidence.slice(0, 220),
      remediation: f.remediation.slice(0, 260),
    })),
  };

  const compressed = zlib
    .deflateRawSync(Buffer.from(JSON.stringify(compact), "utf8"))
    .toString("base64url");
  const sig = signTokenBody(compressed);
  return `${compressed}.${sig}`;
}

export function verifyReportToken(token: string): ReportPayload | null {
  if (!token) return null;
  const dotIdx = token.lastIndexOf(".");
  if (dotIdx === -1) return null;
  const body = token.slice(0, dotIdx);
  const sig = token.slice(dotIdx + 1);

  const expected = signTokenBody(body);
  const a = Buffer.from(sig, "utf8");
  const b = Buffer.from(expected, "utf8");
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return null;
  }

  try {
    const raw = zlib.inflateRawSync(Buffer.from(body, "base64url")).toString("utf8");
    const parsed = JSON.parse(raw) as ReportPayload;
    if (parsed.v !== 1 || !parsed.targetUrl) return null;
    return parsed;
  } catch {
    return null;
  }
}
