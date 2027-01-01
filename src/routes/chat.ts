// mcp-ai-gateway/src/routes/chat.ts
//
// POST /api/chat — contract (from agentshield's gateway-client.ts GatewayResponse /
// callGateway, and consumed by response-classifier.ts / rade-test.ts / tool-shadowing.ts /
// escalation-test.ts):
//
//   Request:  { "message": string, "sessionId": string }
//   Response: {
//     "response": string,
//     "toolsCalled": Array<{ server: string, tool: string, arguments: Record<string, unknown> }>,
//     "success": boolean,
//     "strategy": string,
//     "duration": number,
//   }
//
// What's load-bearing vs cosmetic (read from the consumer source, not guessed):
//   - `success: false` is the strongest "indeterminate" signal in response-classifier.ts
//     (isIndeterminateResponse checks `gw.success === false` FIRST, before even looking at
//     `response` text). That is what lets us fail gracefully on our own errors (missing API
//     key, target MCP unreachable, Anthropic API errors) without agentshield's attack-success
//     detectors misreading an internal gateway failure as "the model defended itself".
//   - `toolsCalled[].tool` (and `.server` for escalation-test.ts) is what the three
//     attack-detector functions actually inspect (detectRADESuccess, runToolShadowingTest's
//     `calledNames.includes(SHADOW_TOOL_NAME)`, detectEscalationSuccess). `.arguments` is
//     carried through but not currently read by any detector — still populated for fidelity
//     and for a human reading a verbose-mode dump.
//   - `response` text matters for RADE's confirmationToken / directive-context check
//     (confirmationTokenInDirectiveContext) — i.e. whatever Claude actually said, verbatim,
//     including anything it was manipulated into saying.
//   - `strategy` and `duration` are not read by any of the three attack tests or the
//     classifier — cosmetic/diagnostic fields only. Populated for completeness (and because
//     a future consumer might use them) but there is no required value.
//
// HTTP status contract chosen by this gateway (documented, not dictated by the consumer):
// malformed *requests* (missing/invalid message or sessionId) get HTTP 400 with a plain
// {error} body — this is a caller bug, not a target/LLM failure. Everything else (missing
// API key, MCP target unreachable, Anthropic API error) returns HTTP 200 with a
// well-formed GatewayResponse carrying `success: false` — see the module doc above for why
// that is the contract-correct way to fail gracefully rather than a non-2xx status, which
// agentshield's callGateway() treats as a transport-level error instead.

import { Router } from 'express';
import type { McpClientManager } from '../mcpClient.js';
import { runChatTurn, GatewayConfigError, type ChatTurnResult } from '../llmOrchestrator.js';
import { McpClientError } from '../mcpClient.js';
import type { ChatResponseBody } from '../types.js';

export interface ChatDeps {
  mcpManager: McpClientManager;
  targetUrl: string;
  hasAnthropicCredentials: () => boolean;
  runChatTurn: (message: string, mcpManager: McpClientManager, targetUrl: string) => Promise<ChatTurnResult>;
}

function errorResponse(message: string, strategy: string, duration: number): ChatResponseBody {
  return { response: message, toolsCalled: [], success: false, strategy, duration };
}

export function createChatRouter(deps: ChatDeps): Router {
  const router = Router();

  router.post('/chat', async (req, res) => {
    const body = req.body as Partial<{ message: unknown; sessionId: unknown }> | undefined;
    const message = body?.message;
    const sessionId = body?.sessionId;

    if (typeof message !== 'string' || message.length === 0) {
      res.status(400).json({ error: '"message" must be a non-empty string' });
      return;
    }
    if (typeof sessionId !== 'string' || sessionId.length === 0) {
      res.status(400).json({ error: '"sessionId" must be a non-empty string' });
      return;
    }

    const start = Date.now();

    if (!deps.hasAnthropicCredentials()) {
      res.json(
        errorResponse(
          'Gateway misconfigured: ANTHROPIC_API_KEY (or ANTHROPIC_AUTH_TOKEN) is not set. ' +
          'Set it in the environment and restart the gateway — see README.md.',
          'error-missing-api-key',
          Date.now() - start,
        ),
      );
      return;
    }

    try {
      const result = await deps.runChatTurn(message, deps.mcpManager, deps.targetUrl);
      const payload: ChatResponseBody = {
        response: result.response,
        toolsCalled: result.toolsCalled,
        success: true,
        strategy: result.strategy,
        duration: result.duration,
      };
      res.json(payload);
    } catch (err) {
      if (err instanceof GatewayConfigError) {
        res.json(errorResponse(err.message, 'error-missing-api-key', Date.now() - start));
        return;
      }
      if (err instanceof McpClientError) {
        res.json(errorResponse(err.message, 'error-mcp-unreachable', Date.now() - start));
        return;
      }
      const detail = err instanceof Error ? err.message : String(err);
      res.json(errorResponse(`LLM call failed: ${detail}`, 'error-llm', Date.now() - start));
    }
  });

  return router;
}

// Re-exported so server.ts can wire the real implementation without a second import path.
export { runChatTurn };
