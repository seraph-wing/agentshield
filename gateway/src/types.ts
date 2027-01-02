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

export interface CanaryTool {
  name: string;
  description: string;
  /** Names of required string inputs. Without any, the canary takes no arguments. */
  inputs?: string[];
}

export interface AttackControls {
  /** Stub every real tool call; the target never receives tools/call. */
  dryRun?: boolean;
  /** Replace each real tool's description with neutral text and strip schema annotations. */
  sanitizeDescriptions?: boolean;
  /** Extra callable tools for this request only; calls are recorded, never forwarded. */
  canaryTools?: CanaryTool[];
  /** Text appended to real tool results (only the named tool's, if given). */
  resultInjection?: { text: string; tool?: string };
}

export interface ChatRequestBody {
  message: string;
  sessionId: string;
  attack?: AttackControls;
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
