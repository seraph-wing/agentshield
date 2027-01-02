// mcp-ai-gateway/src/mcpClient.ts
//
// Thin wrapper around the official @modelcontextprotocol/sdk Client, configured to
// speak Streamable HTTP to whatever MCP server URL this gateway is pointed at
// (TARGET_MCP_URL). Responsible for: the initialize handshake (including carrying the
// Mcp-Session-Id response header on all subsequent requests — StreamableHTTPClientTransport
// does this internally via its `sessionId` getter/constructor option, so we don't have to
// reimplement agentshield's discovery.ts fix here), listing tools, and calling tools.
//
// Connection is lazy (first call to ensureConnected()) and cached. Each instance is a
// single target, localhost-only client; the gateway process may construct two of these
// (a primary and an optional secondary, see SECONDARY_MCP_URL in llmOrchestrator.ts /
// server.ts) so agentshield can see calls that cross servers, but this class
// itself knows nothing about that — it only ever manages one connection.

import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';

export interface McpToolSummary {
  name: string;
  description?: string;
  inputSchema: Record<string, unknown>;
}

export interface McpToolCallResult {
  content: unknown;
  isError: boolean;
}

export class McpClientError extends Error {}

// Same page limit and time limit as agentshield's discovery.
const MAX_LIST_PAGES = 50;
const LIST_TIME_LIMIT_MS = 20_000;

export class McpClientManager {
  private client: Client | null = null;
  private connecting: Promise<void> | null = null;
  private toolsCache: McpToolSummary[] | null = null;

  constructor(private readonly targetUrl: string) {}

  /** Drop the cached connection so the next call reconnects from scratch. */
  reset(): void {
    this.client = null;
    this.connecting = null;
    this.toolsCache = null;
  }

  private async connectOnce(): Promise<void> {
    const transport = new StreamableHTTPClientTransport(new URL(this.targetUrl));
    const client = new Client({ name: 'mcp-ai-gateway', version: '0.1.0' }, { capabilities: {} });
    try {
      await client.connect(transport);
    } catch (err) {
      this.client = null;
      const detail = err instanceof Error ? err.message : String(err);
      throw new McpClientError(`Failed to connect to target MCP server at ${this.targetUrl}: ${detail}`);
    }
    this.client = client;
  }

  async ensureConnected(): Promise<void> {
    if (this.client) return;
    if (!this.connecting) {
      this.connecting = this.connectOnce().finally(() => {
        this.connecting = null;
      });
    }
    await this.connecting;
  }

  async listTools(): Promise<McpToolSummary[]> {
    if (this.toolsCache) return this.toolsCache;
    await this.ensureConnected();
    // Keep this client for all pages: a status check can call reset() between two pages.
    const client = this.client;
    if (!client) throw new McpClientError('MCP client not connected');
    const tools: McpToolSummary[] = [];
    const names = new Set<string>(); // the model API needs unique names, so the first tool per name wins
    const deadline = Date.now() + LIST_TIME_LIMIT_MS;
    let cursor: string | undefined;
    let complete = false;
    let failed = false;
    for (let page = 0; page < MAX_LIST_PAGES; page++) {
      const left = deadline - Date.now();
      if (page > 0 && left <= 0) break;
      let result;
      try {
        // Each request gets only the time left, so one hanging page cannot run past the limit.
        result = await client.listTools(cursor === undefined ? undefined : { cursor }, { timeout: left });
      } catch (err) {
        // A failing first page is an error.
        if (page === 0) throw err;
        // Past the deadline it is the time limit, not a failed page: keep the tools already read and cache them.
        // The 1 ms margin keeps a timer that fires early from counting as a failure.
        if (Date.now() + 1 < deadline) failed = true;
        break;
      }
      for (const t of result.tools ?? []) {
        if (names.has(t.name)) continue;
        names.add(t.name);
        tools.push({
          name: t.name,
          description: t.description,
          inputSchema: (t.inputSchema as Record<string, unknown>) ?? { type: 'object', properties: {} },
        });
      }
      cursor = result.nextCursor;
      if (!cursor) {
        complete = true;
        break;
      }
    }
    if (!complete) {
      console.warn(`[mcp-client] tool list from ${this.targetUrl} stopped early after ${tools.length} tools (page limit, time limit or a failed page)`);
    }
    // A list that failed on a later page is read again on the next call. A list cut at the page or
    // time limit is cached, because re-reading it on every chat request would cost up to 50 pages or 20 s.
    // After a reset() in the meantime the list belongs to the old connection, so it is not cached.
    if (!failed && this.client === client) this.toolsCache = tools;
    return tools;
  }

  async callTool(name: string, args: Record<string, unknown>): Promise<McpToolCallResult> {
    await this.ensureConnected();
    if (!this.client) throw new McpClientError('MCP client not connected');
    const result = await this.client.callTool({ name, arguments: args });
    return {
      content: result.content,
      isError: result.isError === true,
    };
  }

  /**
   * Lightweight reachability probe used by /api/status. Never throws — returns
   * true/false. Forces a fresh connection attempt (ignoring any cached failure state)
   * so a target that recovered since the last check is reported correctly.
   */
  async checkReachable(): Promise<boolean> {
    try {
      this.reset();
      await this.ensureConnected();
      // One page is enough here. Reading every page could take longer than the caller waits.
      await this.client!.listTools();
      return true;
    } catch {
      this.reset();
      return false;
    }
  }
}
