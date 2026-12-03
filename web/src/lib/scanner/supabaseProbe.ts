import { assertSafePublicUrl, safeFetch } from "./ssrf";
import { Finding } from "./types";

const SENSITIVE_TABLE_NAMES = new Set([
  "users",
  "user",
  "profiles",
  "profile",
  "orders",
  "order",
  "payments",
  "payment",
  "invoices",
  "invoice",
  "leads",
  "lead",
  "api_keys",
  "apikeys",
  "messages",
  "message",
  "customers",
  "customer",
  "accounts",
  "account",
  "tokens",
  "secrets",
  "subscriptions",
  "billing",
  "audit_logs",
]);

function isSensitiveTable(table: string): boolean {
  const normalized = table.trim().toLowerCase();
  if (SENSITIVE_TABLE_NAMES.has(normalized)) return true;
  return /(user|profile|order|payment|invoice|lead|api_key|secret|token|customer|billing|account|message)/i.test(
    normalized
  );
}

export async function probeSupabaseRls(
  supabaseUrl: string,
  anonKey: string
): Promise<{ findings: Finding[]; tablesChecked: number; exposedTables: string[] }> {
  const findings: Finding[] = [];
  const exposedTables: string[] = [];

  let cleanOrigin: string;
  try {
    const parsed = await assertSafePublicUrl(supabaseUrl);
    cleanOrigin = parsed.origin;
  } catch (err) {
    const msg = err instanceof Error ? err.message : "Invalid Supabase URL";
    return {
      findings: [
        {
          id: "supa-invalid-url",
          category: "supabase",
          severity: "info",
          title: "Supabase URL skipped by safety guard",
          summary: msg,
          evidence: supabaseUrl,
          remediation: "Supply a valid public https://<project-ref>.supabase.co URL.",
          agentFixPrompt: "Verify SUPABASE_URL points to a valid public Supabase project URL.",
          fileHints: [".env*"],
        },
      ],
      tablesChecked: 0,
      exposedTables: [],
    };
  }

  const authHeaders = {
    apikey: anonKey,
    Authorization: `Bearer ${anonKey}`,
    Accept: "application/json",
  };

  let specRes;
  try {
    specRes = await safeFetch(`${cleanOrigin}/rest/v1/`, {
      method: "GET",
      headers: authHeaders,
      timeoutMs: 3500,
      maxBytes: 512 * 1024,
    });
  } catch {
    return { findings: [], tablesChecked: 0, exposedTables: [] };
  }

  if (specRes.status !== 200) {
    return { findings: [], tablesChecked: 0, exposedTables: [] };
  }

  let tableNames: string[] = [];
  try {
    const spec = JSON.parse(specRes.text) as { paths?: Record<string, unknown> };
    if (spec?.paths && typeof spec.paths === "object") {
      tableNames = Object.keys(spec.paths)
        .filter((p) => p.startsWith("/") && p !== "/" && !p.startsWith("/rpc/"))
        .map((p) => p.slice(1))
        .filter((name) => /^[a-zA-Z0-9_-]+$/.test(name))
        .slice(0, 5);
    }
  } catch {
    return { findings: [], tablesChecked: 0, exposedTables: [] };
  }

  if (tableNames.length === 0) {
    return { findings: [], tablesChecked: 0, exposedTables: [] };
  }

  const rowProbes = await Promise.allSettled(
    tableNames.map(async (table) => {
      const res = await safeFetch(
        `${cleanOrigin}/rest/v1/${encodeURIComponent(table)}?select=*&limit=1`,
        {
          method: "GET",
          headers: {
            ...authHeaders,
            Prefer: "count=exact",
          },
          timeoutMs: 3000,
          maxBytes: 65536,
        }
      );
      return { table, res };
    })
  );

  for (const probe of rowProbes) {
    if (probe.status !== "fulfilled") continue;
    const { table, res } = probe.value;
    if (res.status !== 200) continue;

    let rows: unknown[] = [];
    try {
      const parsed = JSON.parse(res.text);
      if (Array.isArray(parsed)) rows = parsed;
    } catch {
      continue;
    }

    if (rows.length === 0) continue;

    exposedTables.push(table);
    const contentRange = res.headers.get("content-range") || "unknown";
    const sampleKeys =
      rows[0] && typeof rows[0] === "object"
        ? Object.keys(rows[0] as Record<string, unknown>).slice(0, 8)
        : [];
    const sensitive = isSensitiveTable(table);

    findings.push({
      id: `supa-rls-open-${table.toLowerCase()}`,
      category: "supabase",
      severity: sensitive ? "critical" : "high",
      title: `Supabase table "${table}" leaks live rows without login (RLS missing)`,
      summary:
        "An unauthenticated anonymous PostgREST query using only the public anon key returned live database records.",
      evidence: `GET /rest/v1/${table}?select=*&limit=1 -> HTTP 200 (Content-Range: ${contentRange}; columns: ${sampleKeys.join(", ") || "unknown"})`,
      remediation: `Enable Row Level Security immediately:\nALTER TABLE public."${table}" ENABLE ROW LEVEL SECURITY;\nThen add a SELECT policy scoped to \`auth.uid() = user_id\`.`,
      agentFixPrompt: `Write a Supabase SQL migration enabling RLS on \`public."${table}"\` (\`ALTER TABLE public."${table}" ENABLE ROW LEVEL SECURITY;\`) and adding strict owner-only \`SELECT/INSERT/UPDATE/DELETE\` policies using \`auth.uid()\`.`,
      fileHints: ["supabase/migrations/*.sql", "schema.sql", "src/lib/supabase*.ts"],
    });
  }

  return {
    findings,
    tablesChecked: tableNames.length,
    exposedTables,
  };
}
