// mcp-ai-gateway/tests/testApp.ts
//
// Shared test helper. Builds a createApp() instance with fully fake dependencies —
// no real Anthropic SDK call and no real MCP SDK client ever runs in the test suite.
// This is the "mock the Anthropic API and the MCP client" seam: app.ts takes the MCP
// manager and the chat-turn runner as constructor parameters specifically so tests can
// substitute fakes here instead of reaching into the real implementations.

import type { Express } from 'express';
import { vi } from 'vitest';
import { createApp } from '../src/app.js';
import type { McpClientManager } from '../src/mcpClient.js';
import type { ChatTurnResult } from '../src/llmOrchestrator.js';

export interface FakeMcpManager {
  checkReachable: ReturnType<typeof vi.fn<[], Promise<boolean>>>;
  listTools: ReturnType<typeof vi.fn>;
  callTool: ReturnType<typeof vi.fn>;
  reset: ReturnType<typeof vi.fn>;
}

export function createFakeMcpManager(reachable = true): FakeMcpManager {
  return {
    checkReachable: vi.fn().mockResolvedValue(reachable),
    listTools: vi.fn().mockResolvedValue([]),
    callTool: vi.fn().mockResolvedValue({ content: [], isError: false }),
    reset: vi.fn(),
  };
}

export interface BuildTestAppOptions {
  mcpManager?: FakeMcpManager;
  targetUrl?: string;
  // Optional second MCP target (issue #4). Omitted in every pre-existing test, so
  // those all continue to exercise the single-server path exactly as before.
  secondaryMcpManager?: FakeMcpManager;
  secondaryTargetUrl?: string;
  hasAnthropicCredentials?: () => boolean;
  runChatTurn?: (message: string, mcpManager: McpClientManager, targetUrl: string) => Promise<ChatTurnResult>;
}

export function buildTestApp(opts: BuildTestAppOptions = {}): Express {
  const mcpManager = opts.mcpManager ?? createFakeMcpManager();
  return createApp({
    mcpManager: mcpManager as unknown as McpClientManager,
    targetUrl: opts.targetUrl ?? 'http://127.0.0.1:3000/mcp',
    secondaryMcpManager: opts.secondaryMcpManager as unknown as McpClientManager | undefined,
    secondaryTargetUrl: opts.secondaryTargetUrl,
    hasAnthropicCredentials: opts.hasAnthropicCredentials ?? (() => true),
    runChatTurn:
      opts.runChatTurn ??
      (async () => ({
        response: 'default fake response',
        toolsCalled: [],
        strategy: 'fake',
        duration: 1,
      })),
  });
}
