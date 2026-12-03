import { NextRequest, NextResponse } from "next/server";
import { getAppBaseUrl, mintApiKey } from "@/lib/auth";

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

export async function POST(req: NextRequest) {
  let body: { email?: string };
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ error: "Invalid JSON payload." }, { status: 400 });
  }

  const email = body.email?.trim().toLowerCase() || "";
  if (!EMAIL_RE.test(email)) {
    return NextResponse.json(
      { error: "Please enter a valid work or personal email address." },
      { status: 400 }
    );
  }

  const apiKey = mintApiKey(email, "free");
  const baseUrl = getAppBaseUrl(req.nextUrl.origin);
  const mcpUrl = `${baseUrl}/api/mcp`;

  return NextResponse.json({
    apiKey,
    tier: "free",
    email,
    limits: {
      scansPerMonth: 3,
      findingsPerScan: 3,
    },
    snippets: {
      antigravityCli: `agy plugin install https://github.com/Mokksh-bhatt/shipsafe`,
      cursorJson: JSON.stringify(
        {
          mcpServers: {
            shipsafe: {
              url: mcpUrl,
              headers: {
                Authorization: `Bearer ${apiKey}`,
              },
            },
          },
        },
        null,
        2
      ),
      claudeCodeCli: `claude mcp add --transport http shipsafe ${mcpUrl} --header "Authorization: Bearer ${apiKey}"`,
    },
  });
}
