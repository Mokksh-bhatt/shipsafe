const vscode = require("vscode");

const BASE_URL = "https://shipsafe-sigma.vercel.app";
const SECRET_KEY = "shipsafe.apiKey";

function formatScanReport(url, data) {
  const scan = data.scan || data;
  const lines = [
    "============================================================",
    `ShipSafe Pre-Launch Security Scan: ${url}`,
    `Summary: ${scan.summary || "Scan complete"}`,
    `Score: ${scan.score ?? "N/A"} (${scan.grade || "N/A"}) | Tier: ${(scan.meta && scan.meta.tierApplied) || "free"}`,
    "============================================================",
    "",
  ];

  const findings = Array.isArray(scan.findings) ? scan.findings : [];
  if (findings.length === 0) {
    lines.push("No public leaks or missing-header issues found in this scan.");
  } else {
    for (const f of findings) {
      lines.push(`[${String(f.severity || "info").toUpperCase()}] ${f.title || f.id}`);
      if (f.description) lines.push(`  Detail: ${f.description}`);
      if (f.remediation) lines.push(`  Fix: ${f.remediation}`);
      lines.push("");
    }
  }

  if (data.reportUrl) {
    lines.push(`Audit Certificate: ${BASE_URL}${data.reportUrl}`);
  } else {
    lines.push(`Upgrade for unlimited scans & PDF certificates: ${BASE_URL}/dashboard#pricing`);
  }
  return lines.join("\n");
}

function activate(context) {
  const output = vscode.window.createOutputChannel("ShipSafe");
  const statusBar = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Right, 100);
  statusBar.text = "$(shield) ShipSafe";
  statusBar.tooltip = "ShipSafe Pre-Launch Security Scanner — Click for actions";
  statusBar.command = "shipsafe.menu";
  statusBar.show();

  const scanUrlCmd = vscode.commands.registerCommand("shipsafe.scanUrl", async () => {
    const targetUrl = await vscode.window.showInputBox({
      title: "ShipSafe: Scan Live URL",
      prompt: "Enter your deployed staging or production URL (read-only external check)",
      placeHolder: "https://your-app.vercel.app",
      validateInput: (val) => {
        if (!val || !/^https?:\/\//i.test(val.trim())) {
          return "Enter a valid http:// or https:// URL";
        }
        return undefined;
      },
    });
    if (!targetUrl) return;

    const apiKey = await context.secrets.get(SECRET_KEY);
    await vscode.window.withProgress(
      {
        location: vscode.ProgressLocation.Notification,
        title: `ShipSafe scanning ${targetUrl.trim()}...`,
        cancellable: false,
      },
      async () => {
        try {
          const headers = { "Content-Type": "application/json" };
          if (apiKey) headers.Authorization = `Bearer ${apiKey}`;

          const res = await fetch(`${BASE_URL}/api/scan`, {
            method: "POST",
            headers,
            body: JSON.stringify({ url: targetUrl.trim() }),
          });
          const data = await res.json();
          if (!res.ok) {
            vscode.window.showErrorMessage(`ShipSafe scan failed: ${data.error || res.statusText}`);
            return;
          }

          output.clear();
          output.appendLine(formatScanReport(targetUrl.trim(), data));
          output.show(true);

          const scan = data.scan || data;
          const action = await vscode.window.showInformationMessage(
            `ShipSafe: ${scan.summary || "Scan complete"}`,
            data.reportUrl ? "Open Audit Report" : "Get Pro Key"
          );
          if (action === "Open Audit Report" && data.reportUrl) {
            vscode.env.openExternal(vscode.Uri.parse(`${BASE_URL}${data.reportUrl}`));
          } else if (action === "Get Pro Key") {
            vscode.env.openExternal(vscode.Uri.parse(`${BASE_URL}/dashboard`));
          }
        } catch (err) {
          vscode.window.showErrorMessage(
            `ShipSafe network error: ${err instanceof Error ? err.message : String(err)}`
          );
        }
      }
    );
  });

  const setApiKeyCmd = vscode.commands.registerCommand("shipsafe.setApiKey", async () => {
    const key = await vscode.window.showInputBox({
      title: "ShipSafe: Set API Key",
      prompt: `Paste your ShipSafe API key from ${BASE_URL}/dashboard (stored securely in IDE SecretStorage)`,
      password: true,
      placeHolder: "ss_free_... or ss_pro_...",
    });
    if (!key) return;
    await context.secrets.store(SECRET_KEY, key.trim());
    vscode.window.showInformationMessage("ShipSafe API key saved securely.");
  });

  const copyMcpCmd = vscode.commands.registerCommand("shipsafe.copyMcpConfig", async () => {
    const choice = await vscode.window.showQuickPick(
      [
        {
          label: "Antigravity CLI (Full Plugin + PreToolUse Guard Hook)",
          snippet: "agy plugin install https://github.com/Mokksh-bhatt/shipsafe",
        },
        {
          label: "Cursor / Windsurf (mcp.json)",
          snippet: JSON.stringify(
            {
              mcpServers: {
                shipsafe: {
                  url: `${BASE_URL}/api/mcp`,
                  headers: { Authorization: "Bearer YOUR_SHIPSAFE_API_KEY" },
                },
              },
            },
            null,
            2
          ),
        },
        {
          label: "Claude Code CLI",
          snippet: `claude mcp add --transport http shipsafe ${BASE_URL}/api/mcp --header "Authorization: Bearer YOUR_SHIPSAFE_API_KEY"`,
        },
      ],
      { placeHolder: "Select IDE setup snippet to copy" }
    );
    if (!choice) return;
    await vscode.env.clipboard.writeText(choice.snippet);
    vscode.window.showInformationMessage(`Copied ${choice.label} to clipboard.`);
  });

  const openDashboardCmd = vscode.commands.registerCommand("shipsafe.openDashboard", () => {
    vscode.env.openExternal(vscode.Uri.parse(`${BASE_URL}/dashboard`));
  });

  const menuCmd = vscode.commands.registerCommand("shipsafe.menu", async () => {
    const pick = await vscode.window.showQuickPick(
      [
        { label: "$(search) Scan Live URL", command: "shipsafe.scanUrl" },
        { label: "$(key) Set ShipSafe API Key", command: "shipsafe.setApiKey" },
        { label: "$(plug) Copy MCP / Plugin Setup", command: "shipsafe.copyMcpConfig" },
        { label: "$(globe) Open Dashboard & Get Free Key", command: "shipsafe.openDashboard" },
      ],
      { placeHolder: "ShipSafe Pre-Launch Security Scanner" }
    );
    if (pick) {
      vscode.commands.executeCommand(pick.command);
    }
  });

  context.subscriptions.push(
    output,
    statusBar,
    scanUrlCmd,
    setApiKeyCmd,
    copyMcpCmd,
    openDashboardCmd,
    menuCmd
  );
}

function deactivate() {}

module.exports = { activate, deactivate };
