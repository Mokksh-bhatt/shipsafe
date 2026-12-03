import dns from "node:dns/promises";
import net from "node:net";

const BLOCKED_HOSTNAMES = new Set([
  "localhost",
  "localhost.localdomain",
  "metadata.google.internal",
  "metadata",
  "ip6-localhost",
  "ip6-loopback",
]);

function ipv4ToInt(ip: string): number {
  const parts = ip.split(".").map((n) => Number.parseInt(n, 10));
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
    return -1;
  }
  return ((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0;
}

function inCidr4(ip: string, base: string, maskBits: number): boolean {
  const ipNum = ipv4ToInt(ip);
  const baseNum = ipv4ToInt(base);
  if (ipNum < 0 || baseNum < 0) return true;
  const mask = maskBits === 0 ? 0 : (~0 << (32 - maskBits)) >>> 0;
  return (ipNum & mask) === (baseNum & mask);
}

export function isBlockedIp(rawIp: string): boolean {
  let ip = rawIp.trim().toLowerCase();
  if (ip.startsWith("::ffff:")) {
    ip = ip.slice(7);
  }
  const zoneIdx = ip.indexOf("%");
  if (zoneIdx !== -1) {
    ip = ip.slice(0, zoneIdx);
  }

  const version = net.isIP(ip);
  if (version === 4) {
    return (
      inCidr4(ip, "0.0.0.0", 8) ||
      inCidr4(ip, "10.0.0.0", 8) ||
      inCidr4(ip, "100.64.0.0", 10) ||
      inCidr4(ip, "127.0.0.0", 8) ||
      inCidr4(ip, "169.254.0.0", 16) ||
      inCidr4(ip, "172.16.0.0", 12) ||
      inCidr4(ip, "192.0.0.0", 24) ||
      inCidr4(ip, "192.168.0.0", 16) ||
      inCidr4(ip, "198.18.0.0", 15) ||
      inCidr4(ip, "224.0.0.0", 4) ||
      inCidr4(ip, "240.0.0.0", 4)
    );
  }

  if (version === 6) {
    if (ip === "::" || ip === "::1") return true;
    // fc00::/7 (unique local IPv6) -> starts with fc or fd
    if (ip.startsWith("fc") || ip.startsWith("fd")) return true;
    // fe80::/10 (link-local IPv6) -> fe80..febf
    if (/^fe[89ab][0-9a-f]/i.test(ip)) return true;
    // ff00::/8 multicast
    if (ip.startsWith("ff")) return true;
    return false;
  }

  return true;
}

export function normalizeAndValidateUrlSyntax(input: string): URL {
  const trimmed = input.trim();
  if (!trimmed) {
    throw new Error("Target URL is required.");
  }
  const withScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed)
    ? trimmed
    : `https://${trimmed}`;

  let parsed: URL;
  try {
    parsed = new URL(withScheme);
  } catch {
    throw new Error("Invalid URL format.");
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error(`Unsupported protocol "${parsed.protocol}". Only http and https are allowed.`);
  }

  if (!parsed.hostname) {
    throw new Error("Target URL must include a valid hostname.");
  }

  if (parsed.username || parsed.password) {
    throw new Error("Target URLs containing embedded credentials are not allowed.");
  }

  const host = parsed.hostname.toLowerCase();
  if (
    BLOCKED_HOSTNAMES.has(host) ||
    host.endsWith(".local") ||
    host.endsWith(".internal") ||
    host.endsWith(".localhost") ||
    host.endsWith(".home.arpa")
  ) {
    throw new Error(`Blocked internal hostname: ${host}`);
  }

  if (net.isIP(host) !== 0 && isBlockedIp(host)) {
    throw new Error(`Blocked private or reserved IP address: ${host}`);
  }

  return parsed;
}

export async function assertSafePublicUrl(input: string): Promise<URL> {
  const url = normalizeAndValidateUrlSyntax(input);
  const host = url.hostname.toLowerCase();

  if (net.isIP(host) !== 0) {
    if (isBlockedIp(host)) {
      throw new Error(`Blocked private or reserved IP address: ${host}`);
    }
    return url;
  }

  let records: Array<{ address: string; family: number }>;
  try {
    records = await dns.lookup(host, { all: true, verbatim: true });
  } catch {
    throw new Error(`DNS resolution failed for host: ${host}`);
  }

  if (!records.length) {
    throw new Error(`No DNS records found for host: ${host}`);
  }

  for (const rec of records) {
    if (isBlockedIp(rec.address)) {
      throw new Error(`Hostname ${host} resolves to blocked private/internal IP (${rec.address}).`);
    }
  }

  return url;
}

export interface SafeFetchOptions {
  method?: "GET" | "HEAD" | "POST";
  headers?: Record<string, string>;
  body?: string;
  timeoutMs?: number;
  maxRedirects?: number;
  maxBytes?: number;
}

export interface SafeFetchResult {
  url: string;
  status: number;
  headers: Headers;
  text: string;
}

export async function safeFetch(
  inputUrl: string,
  options: SafeFetchOptions = {}
): Promise<SafeFetchResult> {
  const {
    method = "GET",
    headers = {},
    body,
    timeoutMs = 5000,
    maxRedirects = 3,
    maxBytes = 1024 * 1024,
  } = options;

  let currentUrl = (await assertSafePublicUrl(inputUrl)).toString();

  for (let hop = 0; hop <= maxRedirects; hop += 1) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);

    try {
      const response = await fetch(currentUrl, {
        method,
        headers: {
          "User-Agent": "ShipSafe-Scanner/1.0 (+https://67-labs.com)",
          Accept: "*/*",
          ...headers,
        },
        body,
        redirect: "manual",
        signal: controller.signal,
      });

      if (response.status >= 300 && response.status < 400) {
        const location = response.headers.get("location");
        if (!location) {
          return { url: currentUrl, status: response.status, headers: response.headers, text: "" };
        }
        const nextUrl = new URL(location, currentUrl).toString();
        await assertSafePublicUrl(nextUrl);
        currentUrl = nextUrl;
        continue;
      }

      if (method === "HEAD") {
        return { url: currentUrl, status: response.status, headers: response.headers, text: "" };
      }

      const reader = response.body?.getReader();
      if (!reader) {
        return { url: currentUrl, status: response.status, headers: response.headers, text: "" };
      }

      const chunks: Uint8Array[] = [];
      let total = 0;
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (value) {
          const remaining = maxBytes - total;
          if (remaining <= 0) {
            await reader.cancel().catch(() => {});
            break;
          }
          const slice = value.byteLength > remaining ? value.subarray(0, remaining) : value;
          chunks.push(slice);
          total += slice.byteLength;
          if (total >= maxBytes) {
            await reader.cancel().catch(() => {});
            break;
          }
        }
      }

      const text = Buffer.concat(chunks).toString("utf8");
      return { url: currentUrl, status: response.status, headers: response.headers, text };
    } finally {
      clearTimeout(timer);
    }
  }

  throw new Error(`Exceeded maximum redirect hops (${maxRedirects}).`);
}
