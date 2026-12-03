"use client";

import { useState } from "react";
import Link from "next/link";
import {
  AlertCircle,
  Check,
  Copy,
  CreditCard,
  ExternalLink,
  KeyRound,
  Loader2,
  Play,
  ShieldCheck,
} from "lucide-react";
import { InstallTabs } from "@/components/InstallTabs";
import { Navbar } from "@/components/Navbar";
import type { ScanResult } from "@/lib/scanner/types";

interface KeyMintResponse {
  apiKey: string;
  tier: string;
  email: string;
  limits: { scansPerMonth: number; findingsPerScan: number };
}

export default function DashboardPage() {
  const [email, setEmail] = useState("");
  const [minting, setMinting] = useState(false);
  const [mintError, setMintError] = useState<string | null>(null);
  const [keyData, setKeyData] = useState<KeyMintResponse | null>(null);
  const [copiedKey, setCopiedKey] = useState(false);

  const [checkoutNotice, setCheckoutNotice] = useState<string | null>(null);
  const [checkoutPlanLoading, setCheckoutPlanLoading] = useState<"pro" | "agency" | null>(null);

  const [scanUrl, setScanUrl] = useState("https://67-labs.com");
  const [supabaseUrl, setSupabaseUrl] = useState("");
  const [supabaseAnonKey, setSupabaseAnonKey] = useState("");
  const [customKey, setCustomKey] = useState("");
  const [scanning, setScanning] = useState(false);
  const [scanError, setScanError] = useState<string | null>(null);
  const [scanResult, setScanResult] = useState<ScanResult | null>(null);
  const [reportUrl, setReportUrl] = useState<string | null>(null);

  const origin =
    typeof window !== "undefined" ? window.location.origin : "https://shipsafe.vercel.app";
  const activeKey = customKey.trim() || keyData?.apiKey || "YOUR_SHIPSAFE_API_KEY";

  async function handleMintKey(e: React.FormEvent) {
    e.preventDefault();
    setMintError(null);
    setMinting(true);
    try {
      const res = await fetch("/api/keys", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email }),
      });
      const data = await res.json();
      if (!res.ok) {
        setMintError(data.error || "Could not create API key.");
      } else {
        setKeyData(data);
        setCustomKey(data.apiKey);
      }
    } catch {
      setMintError("Network error while creating API key.");
    } finally {
      setMinting(false);
    }
  }

  async function handleUpgrade(plan: "pro" | "agency") {
    setCheckoutNotice(null);
    setCheckoutPlanLoading(plan);
    try {
      const res = await fetch("/api/checkout", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ plan, email: email || undefined }),
      });
      const data = await res.json();
      if (data.configured && data.url) {
        window.location.href = data.url;
        return;
      }
      setCheckoutNotice(
        data.message || data.error || "Checkout is not ready yet on this environment."
      );
    } catch {
      setCheckoutNotice("Network error starting checkout.");
    } finally {
      setCheckoutPlanLoading(null);
    }
  }

  async function handleRunAuthenticatedScan(e: React.FormEvent) {
    e.preventDefault();
    setScanError(null);
    setScanning(true);
    setReportUrl(null);
    try {
      const headers: Record<string, string> = { "Content-Type": "application/json" };
      if (customKey.trim()) {
        headers.Authorization = `Bearer ${customKey.trim()}`;
      }
      const res = await fetch("/api/scan", {
        method: "POST",
        headers,
        body: JSON.stringify({
          url: scanUrl,
          supabaseUrl: supabaseUrl.trim() || undefined,
          supabaseAnonKey: supabaseAnonKey.trim() || undefined,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        setScanError(data.error || "Scan failed.");
        setScanResult(null);
      } else {
        setScanResult(data.scan);
        setReportUrl(data.reportUrl || null);
      }
    } catch {
      setScanError("Failed to execute scan.");
    } finally {
      setScanning(false);
    }
  }

  return (
    <div className="min-h-screen hero-glow">
      <Navbar />

      <main className="mx-auto max-w-5xl px-4 pb-20 pt-10 sm:px-6">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h1 className="text-3xl font-bold text-white">ShipSafe Developer Dashboard</h1>
            <p className="mt-1 text-sm text-slate-400">
              Generate your MCP API key, connect your AI IDE, or run an authenticated live scan.
            </p>
          </div>
          <Link
            href="/docs"
            className="text-xs font-medium text-emerald-300 hover:text-emerald-200 underline underline-offset-4"
          >
            View MCP Tool Documentation
          </Link>
        </div>

        {/* Step 1: Mint API Key */}
        <section className="glass-card mt-8 rounded-2xl p-6">
          <div className="flex items-center gap-2.5">
            <KeyRound className="h-5 w-5 text-emerald-400" />
            <h2 className="text-lg font-semibold text-white">1. Mint Your Free ShipSafe API Key</h2>
          </div>
          <p className="mt-1.5 text-xs text-slate-400">
            Instant HMAC-signed key — 3 free live scans/month, zero credit card required.
          </p>

          <form onSubmit={handleMintKey} className="mt-4 flex flex-col gap-3 sm:flex-row">
            <input
              type="email"
              required
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="founder@yourcompany.com"
              className="flex-1 rounded-xl border border-white/10 bg-slate-950/80 px-4 py-2.5 text-sm text-white placeholder:text-slate-500 focus:border-emerald-400 focus:outline-none"
            />
            <button
              type="submit"
              disabled={minting}
              className="inline-flex items-center justify-center gap-2 rounded-xl bg-emerald-500 px-5 py-2.5 text-sm font-semibold text-slate-950 hover:bg-emerald-400 disabled:opacity-60 cursor-pointer"
            >
              {minting ? <Loader2 className="h-4 w-4 animate-spin" /> : null}
              Generate Free Key
            </button>
          </form>

          {mintError && (
            <div className="mt-3 text-xs text-rose-300">{mintError}</div>
          )}

          {keyData && (
            <div className="mt-4 rounded-xl border border-emerald-500/30 bg-emerald-500/10 p-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-xs font-semibold text-emerald-300">
                  API Key Active ({keyData.tier.toUpperCase()} · {keyData.email})
                </span>
                <button
                  type="button"
                  onClick={() => {
                    navigator.clipboard.writeText(keyData.apiKey);
                    setCopiedKey(true);
                    setTimeout(() => setCopiedKey(false), 1800);
                  }}
                  className="inline-flex items-center gap-1 rounded-lg bg-slate-900 px-3 py-1 text-xs text-white hover:bg-slate-800 cursor-pointer"
                >
                  {copiedKey ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
                  {copiedKey ? "Copied" : "Copy Key"}
                </button>
              </div>
              <code className="mt-2 block break-all rounded-lg bg-slate-950/80 p-3 font-mono text-xs text-emerald-200">
                {keyData.apiKey}
              </code>
            </div>
          )}
        </section>

        {/* Step 2: Connect IDE */}
        <section className="mt-8">
          <h2 className="mb-3 text-lg font-semibold text-white">
            2. Paste Into Antigravity, Cursor, Windsurf, or Claude Code
          </h2>
          <InstallTabs mcpUrl={`${origin}/api/mcp`} apiKeyPlaceholder={activeKey} />
        </section>

        {/* Step 3: Authenticated Scan Runner */}
        <section className="glass-card mt-8 rounded-2xl p-6">
          <div className="flex items-center gap-2.5">
            <Play className="h-5 w-5 text-cyan-400" />
            <h2 className="text-lg font-semibold text-white">3. Run Authenticated Scan</h2>
          </div>

          <form onSubmit={handleRunAuthenticatedScan} className="mt-4 space-y-3">
            <div className="grid gap-3 sm:grid-cols-2">
              <input
                type="text"
                value={scanUrl}
                onChange={(e) => setScanUrl(e.target.value)}
                placeholder="https://yourapp.vercel.app"
                className="rounded-xl border border-white/10 bg-slate-950/80 px-4 py-2.5 text-sm text-white focus:border-emerald-400 focus:outline-none"
              />
              <input
                type="text"
                value={customKey}
                onChange={(e) => setCustomKey(e.target.value)}
                placeholder="Optional: paste ss_free_... or ss_pro_... key"
                className="rounded-xl border border-white/10 bg-slate-950/80 px-4 py-2.5 font-mono text-xs text-white focus:border-emerald-400 focus:outline-none"
              />
            </div>
            <div className="grid gap-3 sm:grid-cols-2">
              <input
                type="text"
                value={supabaseUrl}
                onChange={(e) => setSupabaseUrl(e.target.value)}
                placeholder="Optional Supabase URL (auto-detected if in JS)"
                className="rounded-xl border border-white/10 bg-slate-950/80 px-4 py-2 text-xs text-white focus:border-emerald-400 focus:outline-none"
              />
              <input
                type="text"
                value={supabaseAnonKey}
                onChange={(e) => setSupabaseAnonKey(e.target.value)}
                placeholder="Optional Supabase Anon Key"
                className="rounded-xl border border-white/10 bg-slate-950/80 px-4 py-2 text-xs text-white focus:border-emerald-400 focus:outline-none"
              />
            </div>

            <button
              type="submit"
              disabled={scanning}
              className="inline-flex items-center gap-2 rounded-xl bg-cyan-400 px-5 py-2.5 text-sm font-semibold text-slate-950 hover:bg-cyan-300 disabled:opacity-60 cursor-pointer"
            >
              {scanning ? <Loader2 className="h-4 w-4 animate-spin" /> : <ShieldCheck className="h-4 w-4" />}
              Run Live Scan
            </button>
          </form>

          {scanError && (
            <div className="mt-4 rounded-xl border border-rose-500/40 bg-rose-500/10 p-3 text-xs text-rose-200">
              {scanError}
            </div>
          )}

          {scanResult && (
            <div className="mt-5 rounded-xl border border-white/10 bg-slate-950/70 p-4">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <div className="text-sm font-semibold text-white">{scanResult.summary}</div>
                  <div className="mt-1 text-xs text-slate-400">
                    Tier: {scanResult.meta.tierApplied.toUpperCase()} · {scanResult.durationMs}ms
                  </div>
                </div>
                {reportUrl ? (
                  <Link
                    href={reportUrl}
                    target="_blank"
                    className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-500 px-3.5 py-2 text-xs font-semibold text-slate-950 hover:bg-emerald-400"
                  >
                    Open Printable Audit Report
                    <ExternalLink className="h-3.5 w-3.5" />
                  </Link>
                ) : (
                  <span className="text-xs text-slate-400">
                    Pro/Agency keys unlock printable PDF audit URLs
                  </span>
                )}
              </div>

              <div className="mt-4 space-y-2.5">
                {scanResult.findings.map((f) => (
                  <div key={f.id} className="rounded-lg border border-white/10 bg-slate-900/70 p-3">
                    <div className="text-xs font-semibold text-white">
                      [{f.severity.toUpperCase()}] {f.title}
                    </div>
                    <div className="mt-1 text-xs text-slate-300">{f.remediation}</div>
                  </div>
                ))}
              </div>
            </div>
          )}
        </section>

        {/* Pricing / Upgrade */}
        <section id="pricing" className="glass-card mt-8 scroll-mt-24 rounded-2xl p-6">
          <div className="flex items-center gap-2.5">
            <CreditCard className="h-5 w-5 text-emerald-400" />
            <h2 className="text-lg font-semibold text-white">Upgrade Your Plan</h2>
          </div>
          <p className="mt-1 text-xs text-slate-400">
            Unlock unlimited scans, Supabase RLS probes, IDE fix prompts, and white-label PDF reports.
          </p>

          <div className="mt-5 grid gap-4 sm:grid-cols-2">
            <div className="rounded-xl border border-emerald-500/30 bg-slate-950/70 p-5">
              <div className="text-sm font-semibold text-emerald-300">ShipSafe Pro — $49/mo</div>
              <p className="mt-1 text-xs text-slate-400">
                Unlimited live scans, full findings, IDE fix prompts, PDF reports.
              </p>
              <button
                type="button"
                onClick={() => handleUpgrade("pro")}
                disabled={checkoutPlanLoading !== null}
                className="mt-4 inline-flex w-full items-center justify-center gap-2 rounded-xl bg-emerald-500 py-2.5 text-sm font-semibold text-slate-950 hover:bg-emerald-400 disabled:opacity-60 cursor-pointer"
              >
                {checkoutPlanLoading === "pro" ? (
                  <Loader2 className="h-4 w-4 animate-spin" />
                ) : null}
                Upgrade to Pro ($49/mo)
              </button>
            </div>

            <div className="rounded-xl border border-cyan-500/30 bg-slate-950/70 p-5">
              <div className="text-sm font-semibold text-cyan-300">ShipSafe Agency — $149/mo</div>
              <p className="mt-1 text-xs text-slate-400">
                Up to 15 client apps + white-label agency branding on PDF audit certificates.
              </p>
              <button
                type="button"
                onClick={() => handleUpgrade("agency")}
                disabled={checkoutPlanLoading !== null}
                className="mt-4 inline-flex w-full items-center justify-center gap-2 rounded-xl bg-cyan-400 py-2.5 text-sm font-semibold text-slate-950 hover:bg-cyan-300 disabled:opacity-60 cursor-pointer"
              >
                {checkoutPlanLoading === "agency" ? (
                  <Loader2 className="h-4 w-4 animate-spin" />
                ) : null}
                Upgrade to Agency ($149/mo)
              </button>
            </div>
          </div>

          {checkoutNotice && (
            <div className="mt-4 flex items-start gap-2.5 rounded-xl border border-amber-500/40 bg-amber-500/10 p-3.5 text-xs text-amber-200">
              <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
              <span>{checkoutNotice}</span>
            </div>
          )}
        </section>
      </main>
    </div>
  );
}
