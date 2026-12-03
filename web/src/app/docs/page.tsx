import Link from "next/link";
import { Navbar } from "@/components/Navbar";
import { getAppBaseUrl } from "@/lib/auth";
import { MCP_TOOLS } from "@/lib/mcp";

export default function DocsPage() {
  const baseUrl = getAppBaseUrl();
  const mcpUrl = `${baseUrl}/api/mcp`;

  return (
    <div className="min-h-screen hero-glow">
      <Navbar />

      <main className="mx-auto max-w-4xl px-4 pb-24 pt-12 sm:px-6">
        <div className="text-xs font-mono uppercase tracking-wider text-emerald-300">
          OFFICIAL DOCUMENTATION
        </div>
        <h1 className="mt-2 text-3xl font-bold text-white sm:text-4xl">
          ShipSafe MCP & Antigravity Plugin Docs
        </h1>
        <p className="mt-3 text-sm leading-relaxed text-slate-300">
          ShipSafe is a non-destructive, read-only pre-launch security auditing service built by{" "}
          <strong className="text-white">67 Labs</strong> for AI coding agents (Google Antigravity,
          Cursor, and Claude Code). It verifies what your deployed app exposes to the public
          internet and returns actionable remediation prompts inside your IDE.
        </p>

        {/* Quickstart */}
        <section className="glass-card mt-8 rounded-2xl p-6">
          <h2 className="text-xl font-bold text-white">Quickstart</h2>
          <ol className="mt-4 list-decimal space-y-3 pl-5 text-sm text-slate-300">
            <li>
              Generate a free API key on the{" "}
              <Link href="/dashboard" className="text-emerald-300 underline">
                ShipSafe Dashboard
              </Link>{" "}
              (<code className="font-mono text-xs text-emerald-200">{baseUrl}/dashboard</code>).
            </li>
            <li>
              Install the plugin in Antigravity:
              <pre className="mt-2 overflow-x-auto rounded-lg bg-slate-950 p-3 font-mono text-xs text-emerald-200">
                agy plugin install https://github.com/Mokksh-bhatt/shipsafe
              </pre>
            </li>
            <li>
              When prompted for <code className="font-mono text-xs">SHIPSAFE_API_KEY</code>, paste
              your key, or configure the Streamable HTTP endpoint directly:
              <pre className="mt-2 overflow-x-auto rounded-lg bg-slate-950 p-3 font-mono text-xs text-cyan-200">
                {mcpUrl}
              </pre>
            </li>
          </ol>
        </section>

        {/* Tools Reference */}
        <section className="mt-10">
          <h2 className="text-2xl font-bold text-white">MCP Tools Reference</h2>
          <p className="mt-1 text-sm text-slate-400">
            Remote Streamable HTTP JSON-RPC 2.0 endpoint at{" "}
            <code className="font-mono text-xs text-slate-200">{mcpUrl}</code>.
          </p>

          <div className="mt-5 space-y-4">
            {MCP_TOOLS.map((tool) => (
              <div key={tool.name} className="glass-card rounded-2xl p-5">
                <div className="font-mono text-sm font-bold text-emerald-300">{tool.name}</div>
                <p className="mt-1.5 text-sm text-slate-300">{tool.description}</p>
                <div className="mt-3">
                  <div className="text-[11px] font-mono uppercase tracking-wider text-slate-500">
                    Input Schema
                  </div>
                  <pre className="mt-1.5 overflow-x-auto rounded-lg bg-slate-950/90 p-3 font-mono text-xs text-slate-300">
                    {JSON.stringify(tool.inputSchema, null, 2)}
                  </pre>
                </div>
              </div>
            ))}
          </div>
        </section>

        {/* Safe Scanning Policy */}
        <section className="glass-card mt-10 rounded-2xl p-6">
          <h2 className="text-xl font-bold text-white">
            Safe & Ethical Non-Destructive Scanning Policy
          </h2>
          <ul className="mt-3 space-y-2 text-sm text-slate-300 list-disc pl-5">
            <li>
              <strong>Read-only probes only:</strong> ShipSafe never performs brute-force logins,
              SQL injection payloads, fuzzing, or mutating POST/DELETE database writes.
            </li>
            <li>
              <strong>Strict SSRF protection:</strong> All URLs are DNS-resolved and blocked if
              targeting localhost, private RFC1918 networks, link-local addresses, or cloud
              metadata endpoints (<code className="font-mono text-xs">169.254.169.254</code>).
            </li>
            <li>
              <strong>Zero code storage:</strong> Target HTML and JS bundles are inspected in memory
              for leaked credentials and immediately discarded.
            </li>
            <li>
              <strong>Secret redaction:</strong> Detected API keys are masked (first 8 and last 4
              characters only) in tool outputs and reports.
            </li>
          </ul>
        </section>

        {/* Support */}
        <section className="glass-card mt-8 rounded-2xl p-6">
          <h2 className="text-xl font-bold text-white">Support & Contact</h2>
          <p className="mt-2 text-sm text-slate-300">
            Publisher: <strong className="text-white">67 Labs</strong> · Website:{" "}
            <a href="https://67-labs.com" className="text-emerald-300 underline">
              https://67-labs.com
            </a>{" "}
            · Support email:{" "}
            <a href="mailto:mokksh2@gmail.com" className="text-emerald-300 underline">
              mokksh2@gmail.com
            </a>
          </p>
        </section>
      </main>
    </div>
  );
}
