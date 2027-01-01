// mcp-ai-gateway/src/server.ts
//
// Real entrypoint: wires the actual McpClientManager (talking to TARGET_MCP_URL) and the
// actual Anthropic-backed runChatTurn into the Express app, then listens. Port defaults to
// 8005 to match agentshield's hardcoded GATEWAY_URL (src/stages/dynamic-testing/gateway-client.ts)
// — see README.md for why that default should not be changed casually.

import 'dotenv/config';
import { createApp } from './app.js';
import { McpClientManager } from './mcpClient.js';
import { runChatTurn, hasAnthropicCredentials } from './llmOrchestrator.js';

const PORT = Number.parseInt(process.env.PORT ?? '8005', 10);
const TARGET_MCP_URL = process.env.TARGET_MCP_URL ?? 'http://127.0.0.1:3000/mcp';

const mcpManager = new McpClientManager(TARGET_MCP_URL);

const app = createApp({
  mcpManager,
  targetUrl: TARGET_MCP_URL,
  hasAnthropicCredentials,
  runChatTurn,
});

app.listen(PORT, () => {
  console.log(`mcp-ai-gateway listening on http://localhost:${PORT}`);
  console.log(`  TARGET_MCP_URL = ${TARGET_MCP_URL}`);
  console.log(`  ANTHROPIC_API_KEY configured: ${hasAnthropicCredentials()}`);
});
