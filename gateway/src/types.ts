// mcp-ai-gateway/src/types.ts
//
// The HTTP contract this service implements. This shape is dictated entirely by
// agentshield's consumer code (src/stages/dynamic-testing/gateway-client.ts and its
// callers rade-test.ts / tool-shadowing.ts / escalation-test.ts) — see README.md
// "Contract" section for the trace of which fields are load-bearing vs cosmetic.

export interface ToolCallRecord {
  server: string;
  tool: string;
  arguments: Record<string, unknown>;
}

export interface ChatRequestBody {
  message: string;
  sessionId: string;
}

export interface ChatResponseBody {
  response: string;
  toolsCalled: ToolCallRecord[];
  success: boolean;
  strategy: string;
  duration: number;
}

export interface StatusResponseBody {
  services: Record<string, boolean>;
}
