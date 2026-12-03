import crypto from "node:crypto";
import { PlanTier } from "./scanner/types";

const DEFAULT_DEV_SECRET = "shipsafe-dev-secret-change-in-prod-please";

export function getSigningSecret(): string {
  return process.env.SHIPSAFE_SIGNING_SECRET || DEFAULT_DEV_SECRET;
}

export function getAppBaseUrl(requestOrigin?: string): string {
  if (process.env.NEXT_PUBLIC_APP_URL) {
    return process.env.NEXT_PUBLIC_APP_URL.replace(/\/+$/, "");
  }
  if (requestOrigin) {
    return requestOrigin.replace(/\/+$/, "");
  }
  if (process.env.VERCEL_PROJECT_PRODUCTION_URL) {
    return `https://${process.env.VERCEL_PROJECT_PRODUCTION_URL}`;
  }
  if (process.env.VERCEL_URL) {
    return `https://${process.env.VERCEL_URL}`;
  }
  return "http://localhost:3000";
}

export interface ApiKeyPayload {
  email: string;
  tier: PlanTier;
  keyId: string;
  iat: number;
}

export type VerifiedKeyResult =
  | ({ valid: true } & ApiKeyPayload)
  | { valid: false; error: string };

function signData(data: string): string {
  return crypto
    .createHmac("sha256", getSigningSecret())
    .update(data)
    .digest("base64url");
}

export function mintApiKey(email: string, tier: PlanTier = "free"): string {
  const cleanEmail = email.trim().toLowerCase();
  const iat = Math.floor(Date.now() / 1000);
  const keyId = crypto
    .createHash("sha256")
    .update(`${cleanEmail}:${iat}:${crypto.randomBytes(6).toString("hex")}`)
    .digest("hex")
    .slice(0, 16);

  const payload: ApiKeyPayload = {
    email: cleanEmail,
    tier,
    keyId,
    iat,
  };

  const encoded = Buffer.from(JSON.stringify(payload), "utf8").toString("base64url");
  const body = `ss_${tier}_${encoded}`;
  const sig = signData(body);
  return `${body}.${sig}`;
}

export function verifyApiKey(rawKey: string | null | undefined): VerifiedKeyResult {
  if (!rawKey || typeof rawKey !== "string") {
    return { valid: false, error: "Missing API key." };
  }
  const trimmed = rawKey.trim();
  const dotIdx = trimmed.lastIndexOf(".");
  if (dotIdx === -1) {
    return { valid: false, error: "Malformed API key." };
  }

  const body = trimmed.slice(0, dotIdx);
  const providedSig = trimmed.slice(dotIdx + 1);
  const match = /^ss_(free|pro|agency)_([A-Za-z0-9_-]+)$/.exec(body);
  if (!match) {
    return { valid: false, error: "Invalid API key prefix." };
  }

  const expectedSig = signData(body);
  const a = Buffer.from(providedSig, "utf8");
  const b = Buffer.from(expectedSig, "utf8");
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return { valid: false, error: "Invalid API key signature." };
  }

  try {
    const json = Buffer.from(match[2], "base64url").toString("utf8");
    const parsed = JSON.parse(json) as Partial<ApiKeyPayload>;
    if (!parsed.email || !parsed.tier || !parsed.keyId || !parsed.iat) {
      return { valid: false, error: "Incomplete API key payload." };
    }
    return {
      valid: true,
      email: parsed.email,
      tier: parsed.tier,
      keyId: parsed.keyId,
      iat: parsed.iat,
    };
  } catch {
    return { valid: false, error: "Corrupted API key payload." };
  }
}

export interface QuotaStatus {
  allowed: boolean;
  used: number;
  limit: number;
  periodLabel: string;
}

const memoryQuotaStore = new Map<string, number>();

function getQuotaBucket(keyId: string, tier: PlanTier): {
  bucketKey: string;
  limit: number;
  periodLabel: string;
  ttlSeconds: number;
} {
  const now = new Date();
  if (tier === "free") {
    const ym = `${now.getUTCFullYear()}-${String(now.getUTCMonth() + 1).padStart(2, "0")}`;
    return {
      bucketKey: `shipsafe:quota:${keyId}:${ym}`,
      limit: 3,
      periodLabel: "month",
      ttlSeconds: 60 * 60 * 24 * 35,
    };
  }
  const ymd = now.toISOString().slice(0, 10);
  return {
    bucketKey: `shipsafe:quota:${keyId}:${ymd}`,
    limit: tier === "agency" ? 500 : 100,
    periodLabel: "day (soft cap)",
    ttlSeconds: 60 * 60 * 36,
  };
}

async function upstashCommand(args: Array<string | number>): Promise<number | null> {
  const url = process.env.UPSTASH_REDIS_REST_URL;
  const token = process.env.UPSTASH_REDIS_REST_TOKEN;
  if (!url || !token) return null;

  try {
    const res = await fetch(url, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${token}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify(args),
    });
    if (!res.ok) return null;
    const data = (await res.json()) as { result?: number | string | null };
    if (data.result === null || data.result === undefined) return 0;
    return Number(data.result);
  } catch {
    return null;
  }
}

export async function peekQuota(keyId: string, tier: PlanTier): Promise<QuotaStatus> {
  const { bucketKey, limit, periodLabel } = getQuotaBucket(keyId, tier);
  const remoteVal = await upstashCommand(["GET", bucketKey]);
  const used = remoteVal !== null ? remoteVal : (memoryQuotaStore.get(bucketKey) ?? 0);
  return {
    allowed: used < limit,
    used,
    limit,
    periodLabel,
  };
}

export async function checkAndIncrementQuota(
  keyId: string,
  tier: PlanTier
): Promise<QuotaStatus> {
  const { bucketKey, limit, periodLabel, ttlSeconds } = getQuotaBucket(keyId, tier);

  const remoteCurrent = await upstashCommand(["GET", bucketKey]);
  if (remoteCurrent !== null) {
    if (remoteCurrent >= limit) {
      return { allowed: false, used: remoteCurrent, limit, periodLabel };
    }
    const next = (await upstashCommand(["INCR", bucketKey])) ?? remoteCurrent + 1;
    if (next === 1) {
      await upstashCommand(["EXPIRE", bucketKey, ttlSeconds]);
    }
    return { allowed: true, used: next, limit, periodLabel };
  }

  const current = memoryQuotaStore.get(bucketKey) ?? 0;
  if (current >= limit) {
    return { allowed: false, used: current, limit, periodLabel };
  }
  const next = current + 1;
  memoryQuotaStore.set(bucketKey, next);
  return { allowed: true, used: next, limit, periodLabel };
}
