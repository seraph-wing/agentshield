// mcp-ai-gateway/src/routes/status.ts
//
// GET /api/status — contract (from agentshield's gateway-client.ts getDownServices /
// checkGatewayReachable):
//   { "services": { "<name>": true|false, ... } }
// Any key other than "overall" whose value is false is treated as a degraded backend
// service by the consumer (warned about, not fatal to the scan). An unreachable /api/status
// endpoint itself (not a false value inside it) is what agentshield treats as fatal
// (D04_ERROR_MESSAGE) — so this handler must never throw or 5xx for a routine degraded
// dependency; it reports degradation as a `false` value in the JSON body instead.

import { Router } from 'express';
import type { McpClientManager } from '../mcpClient.js';

export interface StatusDeps {
  mcpManager: McpClientManager;
  hasAnthropicCredentials: () => boolean;
}

export function createStatusRouter(deps: StatusDeps): Router {
  const router = Router();

  router.get('/status', async (_req, res) => {
    // "llm" is a presence check only (API key configured), not a live Anthropic call —
    // keeps /api/status cheap and side-effect-free. A configured-but-invalid key will
    // surface as a failure on the next /api/chat call instead (see chat.ts).
    const llm = deps.hasAnthropicCredentials();
    const mcpTarget = await deps.mcpManager.checkReachable();

    res.json({
      services: {
        llm,
        mcpTarget,
        overall: llm && mcpTarget,
      },
    });
  });

  return router;
}
