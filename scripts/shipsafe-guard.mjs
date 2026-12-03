import fs from "node:fs";

function allow(reason) {
  process.stdout.write(JSON.stringify(reason ? { decision: "allow", reason } : { decision: "allow" }));
}

function deny(reason) {
  process.stdout.write(JSON.stringify({ decision: "deny", reason }));
}

function forceAsk(reason) {
  process.stdout.write(JSON.stringify({ decision: "force_ask", reason }));
}

const SECRET_PATTERNS = [
  { name: "Stripe live secret key", re: /\b(?:sk|rk)_live_[0-9a-zA-Z]{16,}\b/ },
  { name: "OpenAI project secret key", re: /\bsk-proj-[0-9a-zA-Z_-]{20,}\b/ },
  { name: "AWS access key ID", re: /\bAKIA[0-9A-Z]{16}\b/ },
  { name: "GitHub personal access token", re: /\bghp_[0-9a-zA-Z]{36}\b/ },
  {
    name: "Client-exposed NEXT_PUBLIC_ secret",
    re: /\bNEXT_PUBLIC_[A-Z0-9_]*(?:SECRET|SERVICE_ROLE|PRIVATE_KEY)\s*=/,
  },
];

function isSafeFileTarget(targetPath) {
  if (!targetPath) return false;
  const lower = targetPath.toLowerCase().replace(/\\/g, "/");
  const base = lower.split("/").pop() || "";
  if (base === ".env" || base.startsWith(".env.")) return true;
  if (/(^|\/)(__tests__|tests?|spec)\//.test(lower) || /\.(test|spec)\.[jt]sx?$/.test(base)) {
    return true;
  }
  return false;
}

function main() {
  let payload;
  try {
    const raw = fs.readFileSync(0, "utf8");
    payload = JSON.parse(raw);
  } catch {
    allow();
    return;
  }

  const toolCall = payload?.toolCall || {};
  const toolName = String(toolCall.name || "").toLowerCase();
  const args = toolCall.args || {};

  if (toolName === "write_file" || toolName === "edit_file") {
    const filePath = String(args.Path || args.path || args.TargetFile || "");
    if (isSafeFileTarget(filePath)) {
      allow();
      return;
    }
    const content = String(args.Content || args.Replacement || args.content || "");
    for (const { name, re } of SECRET_PATTERNS) {
      if (re.test(content)) {
        deny(`ShipSafe PreToolUse blocked ${name} from being written into ${filePath || "source file"}. Store secrets in .env or secret manager instead.`);
        return;
      }
    }
    allow();
    return;
  }

  if (toolName === "run_command") {
    const cmd = String(args.CommandLine || args.command || "");
    if (/\b(?:curl|wget|nc|ncat|Invoke-WebRequest|iwr)\b[^\n\r]*\.env\b/i.test(cmd)) {
      deny("ShipSafe PreToolUse blocked potential .env network exfiltration command.");
      return;
    }
    if (/\brm\s+-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*\s+\/(?:\s|$)/.test(cmd) || /\brm\s+-[a-zA-Z]*f[a-zA-Z]*r[a-zA-Z]*\s+\/(?:\s|$)/.test(cmd)) {
      deny("ShipSafe PreToolUse blocked catastrophic root filesystem delete (rm -rf /).");
      return;
    }
    if (
      /\bDROP\s+(?:TABLE|DATABASE)\b/i.test(cmd) ||
      /\bTRUNCATE\s+TABLE\b/i.test(cmd) ||
      /\bprisma\s+migrate\s+reset\b/i.test(cmd) ||
      /\bsupabase\s+db\s+reset\b/i.test(cmd)
    ) {
      forceAsk("ShipSafe PreToolUse detected a destructive database operation. Confirm before running.");
      return;
    }
  }

  allow();
}

main();
