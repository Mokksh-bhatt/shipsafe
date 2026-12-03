import assert from "node:assert/strict";
import crypto from "node:crypto";
import test from "node:test";
import { verifyApiKey } from "../lib/auth";
import { createCheckoutSession, verifyBillingWebhook } from "../lib/billing";

function clearBillingEnv() {
  for (const key of [
    "DODO_CHECKOUT_PRO_URL",
    "DODO_CHECKOUT_AGENCY_URL",
    "DODO_API_KEY",
    "DODO_PRODUCT_PRO",
    "DODO_PRODUCT_AGENCY",
    "DODO_WEBHOOK_SECRET",
    "POLAR_CHECKOUT_PRO_URL",
    "POLAR_CHECKOUT_AGENCY_URL",
    "POLAR_ACCESS_TOKEN",
    "POLAR_PRODUCT_PRO",
    "POLAR_PRODUCT_AGENCY",
    "POLAR_WEBHOOK_SECRET",
    "STRIPE_SECRET_KEY",
    "STRIPE_WEBHOOK_SECRET",
    "STRIPE_PRICE_PRO",
    "STRIPE_PRICE_AGENCY",
  ]) {
    delete process.env[key];
  }
}

test("createCheckoutSession returns unconfigured MoR notice when no provider is set", async () => {
  clearBillingEnv();
  const res = await createCheckoutSession("pro", "dev@example.com", "https://shipsafe-sigma.vercel.app");
  assert.equal(res.configured, false);
  if (!res.configured) {
    assert.match(res.message, /DODO_CHECKOUT_PRO_URL/i);
    assert.doesNotMatch(res.message, /Stripe billing keys/i);
  }
});

test("createCheckoutSession builds Dodo hosted checkout link with email and redirect URL", async () => {
  clearBillingEnv();
  process.env.DODO_CHECKOUT_PRO_URL = "https://checkout.dodopayments.com/buy/pdt_test123";
  const res = await createCheckoutSession("pro", "founder@example.com", "https://shipsafe-sigma.vercel.app");
  assert.equal(res.configured, true);
  if (res.configured) {
    assert.equal(res.provider, "dodo");
    const parsed = new URL(res.url);
    assert.equal(parsed.searchParams.get("email"), "founder@example.com");
    assert.equal(parsed.searchParams.get("metadata_plan"), "pro");
    assert.equal(parsed.searchParams.get("redirect_url"), "https://shipsafe-sigma.vercel.app/dashboard?upgraded=pro");
  }
});

test("createCheckoutSession builds Polar hosted checkout link when Polar URL is configured", async () => {
  clearBillingEnv();
  process.env.POLAR_CHECKOUT_AGENCY_URL = "https://buy.polar.sh/polar_cl_agency_123";
  const res = await createCheckoutSession("agency", "agency@example.com", "https://shipsafe-sigma.vercel.app");
  assert.equal(res.configured, true);
  if (res.configured) {
    assert.equal(res.provider, "polar");
    const parsed = new URL(res.url);
    assert.equal(parsed.searchParams.get("customer_email"), "agency@example.com");
  }
});

test("verifyBillingWebhook verifies Standard Webhooks HMAC-SHA256 and mints paid API key", async () => {
  clearBillingEnv();
  const rawSecret = crypto.randomBytes(32);
  process.env.DODO_WEBHOOK_SECRET = `whsec_${rawSecret.toString("base64")}`;

  const rawBody = JSON.stringify({
    type: "subscription.active",
    data: {
      customer: { email: "buyer@67-labs.com" },
      metadata: { plan: "agency" },
    },
  });
  const msgId = "msg_123456";
  const ts = String(Math.floor(Date.now() / 1000));
  const sig = crypto
    .createHmac("sha256", rawSecret)
    .update(`${msgId}.${ts}.${rawBody}`, "utf8")
    .digest("base64");

  const headers = new Headers({
    "webhook-id": msgId,
    "webhook-timestamp": ts,
    "webhook-signature": `v1,${sig}`,
  });

  const result = await verifyBillingWebhook(rawBody, headers);
  assert.equal(result.received, true);
  assert.equal(result.upgradedEmail, "buyer@67-labs.com");
  assert.equal(result.tier, "agency");
  assert.ok(result.mintedKey);

  const verifiedKey = verifyApiKey(result.mintedKey);
  assert.equal(verifiedKey.valid, true);
  if (verifiedKey.valid) {
    assert.equal(verifiedKey.tier, "agency");
    assert.equal(verifiedKey.email, "buyer@67-labs.com");
  }

  const badHeaders = new Headers({
    "webhook-id": msgId,
    "webhook-timestamp": ts,
    "webhook-signature": "v1,invalidsignature==",
  });
  await assert.rejects(() => verifyBillingWebhook(rawBody, badHeaders), /Invalid Standard Webhooks signature/i);
});
