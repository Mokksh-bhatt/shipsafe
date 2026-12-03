import { NextRequest, NextResponse } from "next/server";
import { handleMcpRequest, JsonRpcRequest, MCP_TOOLS } from "@/lib/mcp";

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization, mcp-session-id, mcp-protocol-version",
};

export async function OPTIONS() {
  return new NextResponse(null, { status: 204, headers: CORS_HEADERS });
}

export async function GET() {
  return NextResponse.json(
    {
      name: "shipsafe-mcp",
      version: "1.0.0",
      protocol: "MCP Streamable HTTP (JSON-RPC 2.0)",
      tools: MCP_TOOLS.map((t) => t.name),
    },
    { status: 200, headers: CORS_HEADERS }
  );
}

export async function POST(req: NextRequest) {
  let body: JsonRpcRequest;
  try {
    body = (await req.json()) as JsonRpcRequest;
  } catch {
    return NextResponse.json(
      {
        jsonrpc: "2.0",
        id: null,
        error: { code: -32700, message: "Parse error: invalid JSON body." },
      },
      { status: 400, headers: CORS_HEADERS }
    );
  }

  const authHeader = req.headers.get("authorization");
  const { status, body: rpcResponse } = await handleMcpRequest(
    body,
    authHeader,
    req.nextUrl.origin
  );

  if (rpcResponse === null) {
    return new NextResponse(null, { status, headers: CORS_HEADERS });
  }

  return NextResponse.json(rpcResponse, { status, headers: CORS_HEADERS });
}
