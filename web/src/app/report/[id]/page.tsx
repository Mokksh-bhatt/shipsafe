import Link from "next/link";
import { ShieldAlert, ShieldCheck } from "lucide-react";
import { PrintButton } from "@/components/PrintButton";
import { verifyReportToken } from "@/lib/report";

export default async function ReportPage({
  params,
}: {
  params: Promise<{ id: string }>;
}) {
  const { id } = await params;
  const report = verifyReportToken(decodeURIComponent(id));

  if (!report) {
    return (
      <div className="min-h-screen bg-[#060911] px-4 py-20 text-center text-slate-200">
        <ShieldAlert className="mx-auto h-12 w-12 text-rose-400" />
        <h1 className="mt-4 text-2xl font-bold text-white">Invalid or Tampered Report Link</h1>
        <p className="mt-2 text-sm text-slate-400">
          This ShipSafe audit report signature could not be verified.
        </p>
        <Link
          href="/"
          className="mt-6 inline-block rounded-xl bg-emerald-500 px-5 py-2.5 text-sm font-semibold text-slate-950"
        >
          Back to ShipSafe
        </Link>
      </div>
    );
  }

  return (
    <div className="min-h-screen bg-[#060911] px-4 py-10 text-slate-100 print:bg-white print:text-slate-900">
      <div className="mx-auto max-w-4xl">
        <div className="no-print mb-6 flex items-center justify-between">
          <Link href="/" className="text-xs text-slate-400 hover:text-white">
            &larr; Back to ShipSafe
          </Link>
          <PrintButton />
        </div>

        <article className="glass-card print-surface rounded-2xl p-8">
          <div className="flex flex-wrap items-start justify-between gap-4 border-b border-white/15 pb-6 print:border-slate-300">
            <div>
              <div className="flex items-center gap-2 text-xs font-mono uppercase tracking-wider text-emerald-400 print:text-emerald-700">
                <ShieldCheck className="h-4 w-4" />
                {report.agencyBrand
                  ? `${report.agencyBrand} · Verified Pre-Launch Security Audit`
                  : "ShipSafe by 67 Labs · Pre-Launch Security Audit"}
              </div>
              <h1 className="mt-2 text-2xl font-bold text-white print:text-slate-900 break-all">
                {report.targetUrl}
              </h1>
              <p className="mt-1 text-xs text-slate-400 print:text-slate-600">
                Scanned: {new Date(report.scannedAt).toUTCString()} · Checks:{" "}
                {report.checksRun.join(", ")} · Duration: {report.durationMs}ms
              </p>
            </div>

            <div className="rounded-2xl border border-emerald-500/40 bg-emerald-500/10 px-5 py-3 text-center print:border-slate-400 print:bg-slate-100">
              <div className="text-3xl font-bold text-emerald-300 print:text-slate-900">
                {report.grade}
              </div>
              <div className="text-xs font-semibold text-slate-200 print:text-slate-700">
                {report.score} / 100
              </div>
            </div>
          </div>

          <div className="mt-6">
            <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-400 print:text-slate-600">
              Executive Summary
            </h2>
            <p className="mt-2 text-sm text-slate-200 print:text-slate-800">{report.summary}</p>
          </div>

          <div className="mt-8">
            <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-400 print:text-slate-600">
              Findings ({report.findings.length})
            </h2>

            {report.findings.length === 0 ? (
              <div className="mt-3 rounded-xl border border-emerald-500/30 bg-emerald-500/10 p-4 text-sm text-emerald-200 print:border-emerald-600 print:text-emerald-900">
                All automated pre-launch security checks passed with zero open leaks or critical header issues.
              </div>
            ) : (
              <div className="mt-3 space-y-4">
                {report.findings.map((f) => (
                  <div
                    key={f.id}
                    className="rounded-xl border border-white/10 bg-slate-950/60 p-4 print:border-slate-300 print:bg-slate-50"
                  >
                    <div className="flex items-center gap-2">
                      <span className="rounded bg-white/10 px-2 py-0.5 font-mono text-[11px] font-bold uppercase print:bg-slate-200 print:text-slate-900">
                        {f.severity}
                      </span>
                      <h3 className="text-sm font-semibold text-white print:text-slate-900">
                        {f.title}
                      </h3>
                    </div>
                    <p className="mt-2 text-xs text-slate-300 print:text-slate-700">{f.summary}</p>
                    <p className="mt-1.5 font-mono text-[11px] text-slate-400 print:text-slate-600 break-all">
                      Evidence: {f.evidence}
                    </p>
                    <p className="mt-2 text-xs text-emerald-300 print:text-emerald-800">
                      Recommended Fix: {f.remediation}
                    </p>
                  </div>
                ))}
              </div>
            )}
          </div>

          <div className="mt-10 border-t border-white/10 pt-4 text-[11px] text-slate-500 print:border-slate-300">
            Cryptographically signed ShipSafe report · Non-destructive read-only external verification.
          </div>
        </article>
      </div>
    </div>
  );
}
