import { NextRequest, NextResponse } from "next/server";
import { verifyBillingWebhook } from "@/lib/billing";

export async function POST(req: NextRequest) {
  const rawBody = await req.text();

  try {
    const result = await verifyBillingWebhook(rawBody, req.headers);
    return NextResponse.json(result, { status: 200 });
  } catch (err) {
    const msg = err instanceof Error ? err.message : "Webhook verification failed.";
    return NextResponse.json({ error: msg }, { status: 400 });
  }
}
