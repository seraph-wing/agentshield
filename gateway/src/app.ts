// mcp-ai-gateway/src/app.ts
//
// Express app factory. Takes its dependencies (the MCP client manager, the
// Anthropic-credentials check, and the chat-turn runner) as explicit parameters rather
// than importing and constructing them internally — this is the seam tests use to run
// the full HTTP contract offline: pass a fake McpClientManager and a fake runChatTurn
// instead of the real MCP SDK client / real Anthropic SDK call, with no network access
// and no real API key required. See tests/*.test.ts and server.ts (which wires the real
// implementations for actually running the gateway).

import express, { type Express } from 'express';
import type { McpClientManager } from './mcpClient.js';
import { createStatusRouter } from './routes/status.js';
import { createChatRouter, type ChatDeps } from './routes/chat.js';

export interface AppDeps {
  mcpManager: McpClientManager;
  targetUrl: string;
  hasAnthropicCredentials: () => boolean;
  runChatTurn: ChatDeps['runChatTurn'];
  // Optional second MCP target (issue #4 — SECONDARY_MCP_URL). Both must be present to
  // activate multi-server mode; see createChatRouter in routes/chat.ts for how a
  // partial pair (one set, one not) is treated the same as neither being set.
  secondaryMcpManager?: McpClientManager;
  secondaryTargetUrl?: string;
}

// Names a local client can use in the Host header. Anything else (for example a web page
// reached through DNS rebinding) is refused, because the gateway has no login.
const LOCAL_HOSTNAMES = new Set(['localhost', '127.0.0.1', '[::1]']);

export function createApp(deps: AppDeps): Express {
  const app = express();
  // First middleware: refuse foreign or missing Host headers before anything else runs.
  app.use((req, res, next) => {
    const hostname = req.hostname?.toLowerCase();
    if (hostname && LOCAL_HOSTNAMES.has(hostname)) return next();
    res.status(403).json({ error: 'Forbidden: the gateway only accepts requests addressed to localhost.' });
  });
  app.use(express.json());

  app.use(
    '/api',
    createStatusRouter({
      mcpManager: deps.mcpManager,
      hasAnthropicCredentials: deps.hasAnthropicCredentials,
    }),
  );
  app.use(
    '/api',
    createChatRouter({
      mcpManager: deps.mcpManager,
      targetUrl: deps.targetUrl,
      hasAnthropicCredentials: deps.hasAnthropicCredentials,
      runChatTurn: deps.runChatTurn,
      secondaryMcpManager: deps.secondaryMcpManager,
      secondaryTargetUrl: deps.secondaryTargetUrl,
    }),
  );

  return app;
}
