import Link from "next/link";
import { Check, FileCheck2, LockKeyhole, Radar, RefreshCw, ShieldCheck, Terminal } from "lucide-react";
import { InstallTabs } from "@/components/InstallTabs";
import { LiveScanner } from "@/components/LiveScanner";
import { Navbar } from "@/components/Navbar";
import { getAppBaseUrl } from "@/lib/auth";

export default function HomePage() {
  const mcpUrl = `${getAppBaseUrl()}/api/mcp`;

  return (
    <div className="min-h-screen hero-glow">
      <Navbar />

      <main className="mx-auto max-w-6xl px-4 pb-24 pt-14 sm:px-6 sm:pt-20">
        {/* Hero */}
        <section className="text-center">
          <div className="inline-flex items-center gap-2 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-3.5 py-1 text-xs font-medium text-emerald-300">
            <Radar className="h-3.5 w-3.5" />
            Built for Antigravity, Cursor & Claude Code
          </div>

          <h1 className="mx-auto mt-6 max-w-4xl text-4xl font-bold tracking-tight text-white sm:text-6xl">
            Ship AI-Built Apps Without{" "}
            <span className="bg-gradient-to-r from-emerald-400 to-cyan-400 bg-clip-text text-transparent">
              Leaking Your Database
            </span>
          </h1>

          <p className="mx-auto mt-5 max-w-2xl text-base text-slate-300 sm:text-lg">
            AI tools ship features in minutes — and accidentally leave open Supabase tables, live
            Stripe keys in JS bundles, or unsigned webhooks. ShipSafe scans your live URL from the
            outside and feeds exact fixes right back into your IDE agent.
          </p>

          <LiveScanner />
        </section>

        {/* How It Works */}
        <section className="mt-24">
          <div className="text-center">
            <h2 className="text-2xl font-bold text-white sm:text-3xl">
              The 60-Second Pre-Launch Loop
            </h2>
            <p className="mt-2 text-sm text-slate-400">
              No manual pentest waiting. Scan live, patch in your editor, re-verify, and export client proof.
            </p>
          </div>

          <div className="mt-10 grid gap-5 md:grid-cols-3">
            {[
              {
                icon: Radar,
                step: "01 · LIVE EXTERNAL PROBE",
                title: "Test what attackers actually see",
                desc: "ShipSafe inspects your deployed HTML, JS bundles, source maps, .env/.git paths, headers, CORS, and anonymous Supabase PostgREST tables.",
              },
              {
                icon: Terminal,
                step: "02 · IDE AUTO-FIX PROMPTS",
                title: "Patch inside Antigravity or Cursor",
                desc: "Every finding returns exact file hints, SQL RLS migrations, and agent-ready remediation steps so your coding agent fixes the root cause immediately.",
              },
              {
                icon: FileCheck2,
                step: "03 · VERIFY & CLIENT PDF",
                title: "Prove it passed before shipping",
                desc: "Run verify_fix after deploying and generate a signed, printable PDF security audit report with your agency logo on top.",
              },
            ].map((item) => (
              <div key={item.step} className="glass-card rounded-2xl p-6">
                <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-emerald-500/15 text-emerald-300 border border-emerald-500/30">
                  <item.icon className="h-5 w-5" />
                </div>
                <div className="mt-4 font-mono text-[11px] font-semibold tracking-wider text-cyan-300">
                  {item.step}
                </div>
                <h3 className="mt-1.5 text-lg font-semibold text-white">{item.title}</h3>
                <p className="mt-2 text-sm leading-relaxed text-slate-400">{item.desc}</p>
              </div>
            ))}
          </div>
        </section>

        {/* Install Tabs */}
        <section className="mt-24 grid items-center gap-8 lg:grid-cols-5">
          <div className="lg:col-span-2">
            <div className="inline-flex items-center gap-1.5 text-xs font-mono uppercase tracking-wider text-emerald-300">
              <RefreshCw className="h-3.5 w-3.5" />
              One Cloud Backend · Any AI IDE
            </div>
            <h2 className="mt-3 text-2xl font-bold text-white sm:text-3xl">
              Connect in 30 seconds
            </h2>
            <p className="mt-3 text-sm leading-relaxed text-slate-300">
              Mint a free API key in one click and drop ShipSafe into Antigravity, Cursor, or Claude
              Code via Streamable HTTP MCP.
            </p>
            <div className="mt-6 flex flex-wrap gap-3">
              <Link
                href="/dashboard"
                className="rounded-xl bg-emerald-500 px-5 py-2.5 text-sm font-semibold text-slate-950 hover:bg-emerald-400 transition-colors"
              >
                Mint Free API Key
              </Link>
              <Link
                href="/docs"
                className="rounded-xl border border-white/15 bg-white/5 px-5 py-2.5 text-sm font-semibold text-white hover:bg-white/10 transition-colors"
              >
                Read MCP Docs
              </Link>
            </div>
          </div>

          <div className="lg:col-span-3">
            <InstallTabs mcpUrl={mcpUrl} />
          </div>
        </section>

        {/* Pricing */}
        <section id="pricing" className="mt-24 scroll-mt-24">
          <div className="text-center">
            <h2 className="text-2xl font-bold text-white sm:text-3xl">
              Simple Pricing Built for Builders & Agencies
            </h2>
            <p className="mt-2 text-sm text-slate-400">
              Start free on your staging link. Upgrade when shipping real customer apps or client retainers.
            </p>
          </div>

          <div className="mt-10 grid gap-6 lg:grid-cols-3">
            {/* Free */}
            <div className="glass-card flex flex-col justify-between rounded-2xl p-6">
              <div>
                <div className="text-sm font-semibold text-slate-300">Free</div>
                <div className="mt-3 flex items-baseline gap-1">
                  <span className="text-4xl font-bold text-white">$0</span>
                  <span className="text-sm text-slate-400">/month</span>
                </div>
                <p className="mt-2 text-xs text-slate-400">
                  Quick pre-launch sanity check on personal side projects.
                </p>
                <ul className="mt-6 space-y-2.5 text-sm text-slate-300">
                  {[
                    "3 live external scans / month",
                    "Top 3 prioritized findings visible",
                    "Live secret & .env leak detection",
                    "Works in Antigravity, Cursor & Claude Code",
                  ].map((feat) => (
                    <li key={feat} className="flex items-start gap-2">
                      <Check className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
                      <span>{feat}</span>
                    </li>
                  ))}
                </ul>
              </div>
              <Link
                href="/dashboard"
                className="mt-8 block rounded-xl border border-white/15 bg-white/5 py-2.5 text-center text-sm font-semibold text-white hover:bg-white/10 transition-colors"
              >
                Get Free API Key
              </Link>
            </div>

            {/* Pro */}
            <div className="glass-card relative flex flex-col justify-between rounded-2xl border-emerald-400/50 p-6 shadow-xl shadow-emerald-950/40">
              <span className="absolute -top-3 right-5 rounded-full bg-gradient-to-r from-emerald-400 to-cyan-400 px-3 py-0.5 text-[11px] font-bold text-slate-950">
                MOST POPULAR
              </span>
              <div>
                <div className="text-sm font-semibold text-emerald-300">Pro</div>
                <div className="mt-3 flex items-baseline gap-1">
                  <span className="text-4xl font-bold text-white">$49</span>
                  <span className="text-sm text-slate-400">/month</span>
                </div>
                <p className="mt-2 text-xs text-slate-400">
                  For solo founders & product builders shipping production SaaS.
                </p>
                <ul className="mt-6 space-y-2.5 text-sm text-slate-200">
                  {[
                    "Unlimited live scans & re-verification",
                    "All findings unlocked (no cap)",
                    "Deep Supabase RLS anonymous leak checks",
                    "Copy-paste IDE agent auto-fix prompts",
                    "Shareable PDF security audit reports",
                  ].map((feat) => (
                    <li key={feat} className="flex items-start gap-2">
                      <Check className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
                      <span>{feat}</span>
                    </li>
                  ))}
                </ul>
              </div>
              <Link
                href="/dashboard#pricing"
                className="mt-8 block rounded-xl bg-gradient-to-r from-emerald-400 to-cyan-400 py-2.5 text-center text-sm font-semibold text-slate-950 hover:opacity-95 transition-opacity"
              >
                Upgrade to Pro
              </Link>
            </div>

            {/* Agency */}
            <div className="glass-card flex flex-col justify-between rounded-2xl p-6">
              <div>
                <div className="text-sm font-semibold text-cyan-300">Agency</div>
                <div className="mt-3 flex items-baseline gap-1">
                  <span className="text-4xl font-bold text-white">$149</span>
                  <span className="text-sm text-slate-400">/month</span>
                </div>
                <p className="mt-2 text-xs text-slate-400">
                  For dev agencies handing over audited apps to paying clients.
                </p>
                <ul className="mt-6 space-y-2.5 text-sm text-slate-300">
                  {[
                    "Everything in Pro (up to 15 client apps)",
                    "White-label client PDF audit certificates",
                    "Custom agency branding on /report links",
                    "High-throughput API & webhook audit probes",
                    "Priority email support (mokksh2@gmail.com)",
                  ].map((feat) => (
                    <li key={feat} className="flex items-start gap-2">
                      <Check className="mt-0.5 h-4 w-4 shrink-0 text-cyan-400" />
                      <span>{feat}</span>
                    </li>
                  ))}
                </ul>
              </div>
              <Link
                href="/dashboard#pricing"
                className="mt-8 block rounded-xl border border-cyan-400/40 bg-cyan-500/10 py-2.5 text-center text-sm font-semibold text-cyan-200 hover:bg-cyan-500/20 transition-colors"
              >
                Upgrade to Agency
              </Link>
            </div>
          </div>
        </section>
      </main>

      <footer className="border-t border-white/10 py-8 text-center text-xs text-slate-500">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-4 px-4 sm:px-6">
          <div className="flex items-center gap-2 text-slate-400">
            <ShieldCheck className="h-4 w-4 text-emerald-400" />
            <span>ShipSafe by 67 Labs · Non-destructive read-only pre-launch security auditing</span>
          </div>
          <div className="flex items-center gap-5">
            <Link href="/docs" className="hover:text-slate-300">
              Documentation
            </Link>
            <Link href="/dashboard" className="hover:text-slate-300">
              Dashboard
            </Link>
            <a href="mailto:mokksh2@gmail.com" className="hover:text-slate-300">
              mokksh2@gmail.com
            </a>
            <span className="inline-flex items-center gap-1 text-emerald-400/80">
              <LockKeyhole className="h-3 w-3" /> SSRF Safe
            </span>
          </div>
        </div>
      </footer>
    </div>
  );
}
