"use client";

import { useState } from "react";
import Link from "next/link";
import { AlertTriangle, ArrowRight, CheckCircle2, Loader2, Lock, ShieldAlert } from "lucide-react";
import type { Finding, ScanResult, Severity } from "@/lib/scanner/types";

const SEVERITY_BADGE: Record<Severity, string> = {
  critical: "border-rose-500/40 bg-rose-500/15 text-rose-300",
  high: "border-orange-500/40 bg-orange-500/15 text-orange-300",
  medium: "border-amber-500/40 bg-amber-500/15 text-amber-300",
  low: "border-sky-500/40 bg-sky-500/15 text-sky-300",
  info: "border-slate-500/40 bg-slate-500/15 text-slate-300",
};

function ScoreBadge({ score, grade }: { score: number; grade: string }) {
  const color =
    score >= 85
      ? "text-emerald-400 border-emerald-500/40 bg-emerald-500/10"
      : score >= 60
      ? "text-amber-300 border-amber-500/40 bg-amber-500/10"
      : "text-rose-400 border-rose-500/40 bg-rose-500/10";

  return (
    <div className={`flex items-center gap-3 rounded-2xl border px-4 py-3 ${color}`}>
      <div className="text-3xl font-bold tracking-tight">{grade}</div>
      <div className="leading-tight">
        <div className="text-sm font-semibold">{score} / 100</div>
        <div className="text-xs opacity-80">Launch Readiness</div>
      </div>
    </div>
  );
}

export function LiveScanner() {
  const [url, setUrl] = useState("https://67-labs.com");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<ScanResult | null>(null);

  async function handleScan(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const res = await fetch("/api/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url }),
      });
      const data = await res.json();
      if (!res.ok) {
        setError(data.error || "Scan failed.");
        setResult(null);
      } else {
        setResult(data.scan as ScanResult);
      }
    } catch {
      setError("Network error while reaching ShipSafe scanner.");
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="mx-auto mt-8 w-full max-w-3xl">
      <form
        onSubmit={handleScan}
        className="glass-card flex flex-col gap-3 rounded-2xl p-3 shadow-2xl shadow-emerald-950/30 sm:flex-row sm:items-center"
      >
        <input
          type="text"
          value={url}
          onChange={(e) => setUrl(e.target.value)}
          placeholder="https://your-staging-app.vercel.app"
          aria-label="Target URL to scan"
          className="flex-1 rounded-xl bg-slate-950/70 px-4 py-3 text-sm text-white placeholder:text-slate-500 border border-white/10 focus:border-emerald-400 focus:outline-none"
        />
        <button
          type="submit"
          disabled={loading}
          className="inline-flex items-center justify-center gap-2 rounded-xl bg-gradient-to-r from-emerald-400 to-cyan-400 px-6 py-3 text-sm font-semibold text-slate-950 shadow-lg shadow-emerald-500/20 hover:opacity-95 disabled:opacity-60 transition-all cursor-pointer"
        >
          {loading ? (
            <>
              <Loader2 className="h-4 w-4 animate-spin" />
              Scanning...
            </>
          ) : (
            <>
              Run Live Scan
              <ArrowRight className="h-4 w-4" />
            </>
          )}
        </button>
      </form>

      <p className="mt-2.5 text-center text-xs text-slate-400">
        Strictly read-only external check · SSRF-protected · Checks live JS bundles, .env/.git leaks, security headers, CORS & Supabase RLS
      </p>

      {error && (
        <div className="mt-5 flex items-center gap-2.5 rounded-xl border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-sm text-rose-200">
          <AlertTriangle className="h-4 w-4 shrink-0 text-rose-400" />
          <span>{error}</span>
        </div>
      )}

      {result && (
        <div className="glass-card mt-6 rounded-2xl p-5 sm:p-6 text-left animate-in fade-in duration-300">
          <div className="flex flex-wrap items-center justify-between gap-4 border-b border-white/10 pb-4">
            <div>
              <div className="text-xs font-mono text-emerald-300">LIVE AUDIT RESULT</div>
              <div className="mt-1 text-base font-semibold text-white break-all">
                {result.meta.finalUrl}
              </div>
              <div className="mt-1 text-xs text-slate-400">
                HTTP {result.meta.httpStatus} · {result.meta.bundlesScanned} JS bundle(s) inspected ·{" "}
                {result.durationMs}ms
              </div>
            </div>
            <ScoreBadge score={result.score} grade={result.grade} />
          </div>

          <div className="mt-4 space-y-3">
            {result.findings.length === 0 ? (
              <div className="flex items-center gap-2.5 rounded-xl border border-emerald-500/30 bg-emerald-500/10 p-4 text-sm text-emerald-200">
                <CheckCircle2 className="h-5 w-5 text-emerald-400 shrink-0" />
                <span>Clean scan — zero exposed secrets, open files, or critical header gaps detected.</span>
              </div>
            ) : (
              result.findings.map((f: Finding) => (
                <div
                  key={f.id}
                  className="rounded-xl border border-white/10 bg-slate-950/60 p-4"
                >
                  <div className="flex flex-wrap items-center gap-2">
                    <span
                      className={`rounded-md border px-2 py-0.5 text-[11px] font-semibold uppercase ${SEVERITY_BADGE[f.severity]}`}
                    >
                      {f.severity}
                    </span>
                    <span className="text-xs uppercase tracking-wider text-slate-500">
                      {f.category}
                    </span>
                    <h3 className="text-sm font-semibold text-white">{f.title}</h3>
                  </div>
                  <p className="mt-2 text-xs text-slate-300">{f.summary}</p>
                  <p className="mt-1.5 font-mono text-[11px] text-slate-400 break-all">
                    Evidence: {f.evidence}
                  </p>
                  <p className="mt-2 text-xs text-emerald-300/90">
                    Fix: {f.remediation}
                  </p>
                </div>
              ))
            )}
          </div>

          {result.lockedCount > 0 && (
            <div className="mt-5 flex flex-col items-start justify-between gap-3 rounded-xl border border-cyan-500/30 bg-gradient-to-r from-cyan-500/10 to-emerald-500/10 p-4 sm:flex-row sm:items-center">
              <div className="flex items-center gap-3">
                <Lock className="h-5 w-5 text-cyan-300 shrink-0" />
                <div>
                  <div className="text-sm font-semibold text-white">
                    +{result.lockedCount} more finding(s) + Antigravity auto-fix prompts locked
                  </div>
                  <div className="text-xs text-slate-300">
                    Unlock full findings, re-verify loop inside your IDE, and client PDF reports.
                  </div>
                </div>
              </div>
              <Link
                href="/dashboard#pricing"
                className="inline-flex shrink-0 items-center gap-1.5 rounded-lg bg-cyan-400 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-cyan-300 transition-colors"
              >
                <ShieldAlert className="h-3.5 w-3.5" />
                Unlock Pro ($49/mo)
              </Link>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
