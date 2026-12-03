import { NextRequest, NextResponse } from "next/server";
import { getAppBaseUrl } from "@/lib/auth";
import { createCheckoutSession } from "@/lib/billing";

export async function POST(req: NextRequest) {
  let body: { plan?: string; email?: string };
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ error: "Invalid JSON payload." }, { status: 400 });
  }

  const plan = body.plan === "agency" ? "agency" : body.plan === "pro" ? "pro" : null;
  if (!plan) {
    return NextResponse.json(
      { error: "Invalid plan selected. Choose 'pro' or 'agency'." },
      { status: 400 }
    );
  }

  try {
    const outcome = await createCheckoutSession(
      plan,
      body.email,
      getAppBaseUrl(req.nextUrl.origin)
    );
    return NextResponse.json(outcome, { status: outcome.configured ? 200 : 200 });
  } catch (err) {
    const message = err instanceof Error ? err.message : "Failed to initialize checkout.";
    return NextResponse.json({ error: message }, { status: 500 });
  }
}
