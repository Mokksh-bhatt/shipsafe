import crypto from "node:crypto";
import Stripe from "stripe";
import { mintApiKey } from "./auth";
import { PlanTier } from "./scanner/types";

let cachedStripe: Stripe | null = null;

function getStripeClient(): Stripe | null {
  const secret = process.env.STRIPE_SECRET_KEY?.trim();
  if (!secret || secret.startsWith("sk_live_or_test")) {
    return null;
  }
  if (!cachedStripe) {
    cachedStripe = new Stripe(secret);
  }
  return cachedStripe;
}

export type CheckoutOutcome =
  | { configured: true; url: string; sessionId: string; provider: "dodo" | "polar" | "stripe" }
  | { configured: false; message: string };

function isConfiguredUrl(val: string | undefined): val is string {
  return Boolean(val && val.trim().startsWith("https://") && !val.includes("xxx"));
}

function appendQueryParams(rawUrl: string, params: Record<string, string | undefined>): string {
  const url = new URL(rawUrl);
  for (const [k, v] of Object.entries(params)) {
    if (v) url.searchParams.set(k, v);
  }
  return url.toString();
}

export async function createCheckoutSession(
  plan: "pro" | "agency",
  email: string | undefined,
  baseUrl: string
): Promise<CheckoutOutcome> {
  const cleanEmail = email?.trim() || undefined;
  const returnUrl = `${baseUrl}/dashboard?upgraded=${plan}`;

  // 1. Dodo Payments (Primary India Merchant of Record)
  const dodoLink =
    plan === "agency"
      ? process.env.DODO_CHECKOUT_AGENCY_URL?.trim()
      : process.env.DODO_CHECKOUT_PRO_URL?.trim();

  if (isConfiguredUrl(dodoLink)) {
    const url = appendQueryParams(dodoLink, {
      email: cleanEmail,
      metadata_plan: plan,
      redirect_url: returnUrl,
    });
    return { configured: true, url, sessionId: "dodo_link", provider: "dodo" };
  }

  const dodoKey = process.env.DODO_API_KEY?.trim();
  const dodoProduct =
    plan === "agency"
      ? process.env.DODO_PRODUCT_AGENCY?.trim()
      : process.env.DODO_PRODUCT_PRO?.trim();

  if (dodoKey && dodoProduct && !dodoKey.includes("xxx")) {
    const dodoBase =
      process.env.DODO_ENV === "test"
        ? "https://test.dodopayments.com"
        : "https://live.dodopayments.com";

    const res = await fetch(`${dodoBase}/checkouts`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${dodoKey}`,
      },
      body: JSON.stringify({
        product_cart: [{ product_id: dodoProduct, quantity: 1 }],
        customer: cleanEmail ? { email: cleanEmail } : undefined,
        metadata: { plan, email: cleanEmail || "" },
        return_url: returnUrl,
      }),
    });

    if (!res.ok) {
      const errBody = await res.text();
      throw new Error(`Dodo checkout error (${res.status}): ${errBody.slice(0, 200)}`);
    }

    const data = (await res.json()) as { checkout_url?: string; session_id?: string };
    if (!data.checkout_url) {
      throw new Error("Dodo checkout response missing checkout_url.");
    }
    return {
      configured: true,
      url: data.checkout_url,
      sessionId: data.session_id || "dodo_session",
      provider: "dodo",
    };
  }

  // 2. Polar.sh (Secondary India Merchant of Record)
  const polarLink =
    plan === "agency"
      ? process.env.POLAR_CHECKOUT_AGENCY_URL?.trim()
      : process.env.POLAR_CHECKOUT_PRO_URL?.trim();

  if (isConfiguredUrl(polarLink)) {
    const url = appendQueryParams(polarLink, {
      customer_email: cleanEmail,
    });
    return { configured: true, url, sessionId: "polar_link", provider: "polar" };
  }

  const polarToken = process.env.POLAR_ACCESS_TOKEN?.trim();
  const polarProduct =
    plan === "agency"
      ? process.env.POLAR_PRODUCT_AGENCY?.trim()
      : process.env.POLAR_PRODUCT_PRO?.trim();

  if (polarToken && polarProduct && !polarToken.includes("xxx")) {
    const res = await fetch("https://api.polar.sh/v1/checkouts/", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${polarToken}`,
      },
      body: JSON.stringify({
        products: [polarProduct],
        customer_email: cleanEmail,
        metadata: { plan },
        success_url: `${returnUrl}&checkout_id={CHECKOUT_ID}`,
      }),
    });

    if (!res.ok) {
      const errBody = await res.text();
      throw new Error(`Polar checkout error (${res.status}): ${errBody.slice(0, 200)}`);
    }

    const data = (await res.json()) as { url?: string; id?: string };
    if (!data.url) {
      throw new Error("Polar checkout response missing url.");
    }
    return {
      configured: true,
      url: data.url,
      sessionId: data.id || "polar_session",
      provider: "polar",
    };
  }

  // 3. Stripe (Optional Legacy Fallback)
  const stripe = getStripeClient();
  const priceId =
    plan === "agency"
      ? process.env.STRIPE_PRICE_AGENCY?.trim()
      : process.env.STRIPE_PRICE_PRO?.trim();

  if (stripe && priceId && !priceId.startsWith("price_xxx")) {
    const session = await stripe.checkout.sessions.create({
      mode: "subscription",
      line_items: [{ price: priceId, quantity: 1 }],
      customer_email: cleanEmail,
      metadata: {
        plan,
        email: cleanEmail?.toLowerCase() || "",
      },
      success_url: `${returnUrl}&session_id={CHECKOUT_SESSION_ID}`,
      cancel_url: `${baseUrl}/dashboard?cancelled=1`,
    });

    if (!session.url) {
      throw new Error("Stripe Checkout session created without a redirect URL.");
    }

    return {
      configured: true,
      url: session.url,
      sessionId: session.id,
      provider: "stripe",
    };
  }

  return {
    configured: false,
    message:
      "Merchant of Record billing is not configured yet. Add DODO_CHECKOUT_PRO_URL & DODO_CHECKOUT_AGENCY_URL (or DODO_API_KEY / POLAR_CHECKOUT_PRO_URL) plus webhook secret in Vercel to activate instant paid upgrades.",
  };
}

export interface WebhookResult {
  received: boolean;
  upgradedEmail?: string;
  tier?: PlanTier;
  mintedKey?: string;
}

function decodeWebhookSecret(secret: string): Buffer {
  const trimmed = secret.trim();
  if (trimmed.startsWith("whsec_")) {
    return Buffer.from(trimmed.slice(6), "base64");
  }
  return Buffer.from(trimmed, "utf8");
}

function verifyStandardWebhookSignature(
  rawBody: string,
  webhookId: string,
  webhookTimestamp: string,
  signatureHeader: string,
  secret: string
): boolean {
  const tsNum = Number(webhookTimestamp);
  if (!Number.isFinite(tsNum)) return false;
  const nowSec = Math.floor(Date.now() / 1000);
  if (Math.abs(nowSec - tsNum) > 300) return false;

  const signedContent = `${webhookId}.${webhookTimestamp}.${rawBody}`;
  const expectedB64 = crypto
    .createHmac("sha256", decodeWebhookSecret(secret))
    .update(signedContent, "utf8")
    .digest("base64");

  const expectedBuf = Buffer.from(expectedB64, "utf8");
  const signatures = signatureHeader.split(/\s+/);
  for (const part of signatures) {
    const [version, val] = part.split(",", 2);
    if (version !== "v1" || !val) continue;
    const providedBuf = Buffer.from(val, "utf8");
    if (
      providedBuf.length === expectedBuf.length &&
      crypto.timingSafeEqual(providedBuf, expectedBuf)
    ) {
      return true;
    }
  }
  return false;
}

function inferTierFromPayload(data: Record<string, unknown>): PlanTier {
  const metadata = (data.metadata as Record<string, unknown> | undefined) || {};
  const planHint = String(
    metadata.plan ?? data.product_name ?? data.product_id ?? ""
  ).toLowerCase();
  if (
    planHint.includes("agency") ||
    (process.env.DODO_PRODUCT_AGENCY && planHint === process.env.DODO_PRODUCT_AGENCY.toLowerCase()) ||
    (process.env.POLAR_PRODUCT_AGENCY && planHint === process.env.POLAR_PRODUCT_AGENCY.toLowerCase())
  ) {
    return "agency";
  }
  return "pro";
}

function extractCustomerEmail(data: Record<string, unknown>): string {
  const customer = (data.customer as Record<string, unknown> | undefined) || {};
  const metadata = (data.metadata as Record<string, unknown> | undefined) || {};
  const email =
    customer.email ??
    data.customer_email ??
    metadata.email ??
    "customer@shipsafe.local";
  return String(email).trim().toLowerCase();
}

export async function verifyBillingWebhook(
  rawBody: string,
  headers: Headers
): Promise<WebhookResult> {
  const webhookId = headers.get("webhook-id");
  const webhookTs = headers.get("webhook-timestamp");
  const webhookSig = headers.get("webhook-signature");

  if (webhookId && webhookTs && webhookSig) {
    const secrets = [
      process.env.DODO_WEBHOOK_SECRET,
      process.env.POLAR_WEBHOOK_SECRET,
    ].filter((s): s is string => Boolean(s && !s.includes("xxx")));

    if (secrets.length === 0) {
      throw new Error("Dodo/Polar webhook secret is not configured.");
    }

    const valid = secrets.some((sec) =>
      verifyStandardWebhookSignature(rawBody, webhookId, webhookTs, webhookSig, sec)
    );
    if (!valid) {
      throw new Error("Invalid Standard Webhooks signature.");
    }

    const event = JSON.parse(rawBody) as {
      type?: string;
      data?: Record<string, unknown>;
    };
    const eventType = event.type || "";
    const data = event.data || {};
    const status = String(data.status || "").toLowerCase();

    const paidEvent =
      eventType === "subscription.active" ||
      eventType === "payment.succeeded" ||
      eventType === "order.paid" ||
      (eventType === "checkout.updated" &&
        (status === "succeeded" || status === "active" || status === "confirmed"));

    if (paidEvent) {
      const email = extractCustomerEmail(data);
      const tier = inferTierFromPayload(data);
      const mintedKey = mintApiKey(email, tier);
      return {
        received: true,
        upgradedEmail: email,
        tier,
        mintedKey,
      };
    }

    return { received: true };
  }

  return verifyStripeWebhook(rawBody, headers.get("stripe-signature"));
}

export async function verifyStripeWebhook(
  rawBody: string,
  sigHeader: string | null
): Promise<WebhookResult> {
  const stripe = getStripeClient();
  const webhookSecret = process.env.STRIPE_WEBHOOK_SECRET?.trim();

  if (!stripe || !webhookSecret || webhookSecret.startsWith("whsec_xxx")) {
    throw new Error("Billing webhook secret is not configured.");
  }
  if (!sigHeader) {
    throw new Error("Missing webhook signature header.");
  }

  const event = stripe.webhooks.constructEvent(rawBody, sigHeader, webhookSecret);

  if (event.type === "checkout.session.completed") {
    const session = event.data.object as Stripe.Checkout.Session;
    const planRaw = session.metadata?.plan;
    const tier: PlanTier = planRaw === "agency" ? "agency" : "pro";
    const email =
      session.customer_details?.email ||
      session.customer_email ||
      session.metadata?.email ||
      "customer@shipsafe.local";

    const mintedKey = mintApiKey(email, tier);
    return {
      received: true,
      upgradedEmail: email,
      tier,
      mintedKey,
    };
  }

  return { received: true };
}
