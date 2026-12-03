import assert from "node:assert/strict";
import test from "node:test";
import { mintApiKey, verifyApiKey } from "../lib/auth";
import { handleMcpRequest } from "../lib/mcp";
import { calculateScoreAndGrade } from "../lib/scanner";
import { analyzeHeaders } from "../lib/scanner/headers";
import { scanTextForSecrets } from "../lib/scanner/leaks";
import { assertSafePublicUrl } from "../lib/scanner/ssrf";

function makeFakeJwt(payloadObj: Record<string, unknown>): string {
  const h = Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url");
  const p = Buffer.from(JSON.stringify(payloadObj)).toString("base64url");
  return `${h}.${p}.fakesignature1234567890`;
}

test("SSRF protection blocks localhost, private IPs, metadata endpoints, and file scheme", async () => {
  const blocked = [
    "http://localhost:3000",
    "http://127.0.0.1",
    "http://169.254.169.254/latest/meta-data",
    "http://10.0.0.1",
    "file:///etc/passwd",
  ];

  for (const target of blocked) {
    await assert.rejects(
      () => assertSafePublicUrl(target),
      /Blocked|Unsupported protocol/i,
      `Expected SSRF guard to block ${target}`
    );
  }
});

test("Secret leak detector flags Stripe, AWS, and Supabase service_role JWT but ignores anon JWT", () => {
  const stripeDemo = "sk_live_" + "51AbCdEfGhIjKlMnOpQrStUvWxYz";
  const awsDemo = "AKIA" + "IOSFODNN7EXAMPLE";
  const serviceJwt = makeFakeJwt({ iss: "supabase", ref: "proj123", role: "service_role" });
  const anonJwt = makeFakeJwt({ iss: "supabase", ref: "proj123", role: "anon" });

  const leakyBundle = `const a="${stripeDemo}"; const b="${awsDemo}"; const s="${serviceJwt}";`;
  const leakyRes = scanTextForSecrets(leakyBundle, "app.js");
  const ids = new Set(leakyRes.findings.map((f) => f.id));

  assert.equal(ids.has("leak-stripe-live"), true);
  assert.equal(ids.has("leak-aws-key"), true);
  assert.equal(ids.has("leak-supabase-service-role"), true);

  const safeBundle = `const url="https://abcdefghijklmnop.supabase.co"; const key="${anonJwt}";`;
  const safeRes = scanTextForSecrets(safeBundle, "safe.js");
  assert.equal(safeRes.findings.length, 0);
  assert.equal(safeRes.supabaseKeys.length, 1);
  assert.equal(safeRes.supabaseUrls[0], "https://abcdefghijklmnop.supabase.co");
});

test("Header analyzer grades secure headers cleanly vs insecure headers poorly", () => {
  const secureFindings = analyzeHeaders({
    finalUrl: "https://example.com/",
    headers: {
      "strict-transport-security": "max-age=31536000; includeSubDomains",
      "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
      "x-frame-options": "DENY",
      "x-content-type-options": "nosniff",
      "referrer-policy": "strict-origin-when-cross-origin",
    },
  });
  assert.equal(secureFindings.length, 0);
  assert.deepEqual(calculateScoreAndGrade(secureFindings), { score: 100, grade: "A" });

  const insecureFindings = analyzeHeaders({
    finalUrl: "http://example.com/",
    headers: {
      "access-control-allow-origin": "*",
      "access-control-allow-credentials": "true",
      "set-cookie": "session_id=abc123; Path=/",
    },
  });
  const scoreRes = calculateScoreAndGrade(insecureFindings);
  assert.equal(insecureFindings.length >= 5, true);
  assert.equal(scoreRes.score < 60, true);
});

test("API key mint and verify round-trip works and rejects tampering", () => {
  const key = mintApiKey("founder@67-labs.com", "pro");
  const verified = verifyApiKey(key);
  assert.equal(verified.valid, true);
  if (verified.valid) {
    assert.equal(verified.email, "founder@67-labs.com");
    assert.equal(verified.tier, "pro");
  }

  const tampered = `${key.slice(0, -4)}AAAA`;
  const rejected = verifyApiKey(tampered);
  assert.equal(rejected.valid, false);
});

test("MCP handler supports initialize, tools/list, account_status, and gates free report generation", async () => {
  const initRes = await handleMcpRequest(
    { jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-03-26" } },
    null
  );
  assert.equal(initRes.status, 200);
  assert.equal((initRes.body?.result as { protocolVersion: string }).protocolVersion, "2025-03-26");

  const listRes = await handleMcpRequest(
    { jsonrpc: "2.0", id: 2, method: "tools/list" },
    null
  );
  const tools = (listRes.body?.result as { tools: Array<{ name: string }> }).tools;
  assert.equal(tools.length, 5);
  assert.deepEqual(
    tools.map((t) => t.name),
    ["scan_live_url", "check_supabase_rls", "verify_fix", "generate_audit_report", "account_status"]
  );

  const freeKey = mintApiKey("test@67-labs.com", "free");

  const statusRes = await handleMcpRequest(
    {
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: { name: "account_status", arguments: {} },
    },
    `Bearer ${freeKey}`
  );
  const statusText = (statusRes.body?.result as { content: Array<{ text: string }> }).content[0].text;
  assert.match(statusText, /Plan: FREE/);

  const gatedRes = await handleMcpRequest(
    {
      jsonrpc: "2.0",
      id: 4,
      method: "tools/call",
      params: { name: "generate_audit_report", arguments: { url: "https://67-labs.com" } },
    },
    `Bearer ${freeKey}`
  );
  const gatedText = (gatedRes.body?.result as { content: Array<{ text: string }> }).content[0].text;
  assert.match(gatedText, /ShipSafe Pro/);
});
