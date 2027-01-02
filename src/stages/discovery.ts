import { randomUUID } from 'crypto';
import { AgentShieldConfig } from '../types/config';
import { StageReport } from '../types/report';
import { StageRunner } from './stage.interface';
import { DiscoveredServer, PromptSummary, ResourceSummary, ToolDefinition } from '../types/discovery';
import { Finding, SeverityLevel } from '../types/findings';
import { applyCveLookup } from '../data/cve-lookup';
import { buildTargetProfile } from '../profile/target-profile';
import { auditServerConfig } from './static-analysis/server-config';

const DEFAULT_PROBE_TIMEOUT_MS = 2000;
const MAX_LIST_PAGES = 50;
// Total time for one list, across all its pages. A slow server cannot hold the scan for longer.
const LIST_TIME_LIMIT_MS = 20_000;
const DEFAULT_SWEEP_PORTS = [8000, 8001, 8002, 8003, 8004, 8005, 8006, 8007, 8008, 8009, 8010];

/**
 * Normalise a raw URL string into `protocol//host:port` canonical form.
 * IPv4 loopback (127.0.0.1) is rewritten to `localhost` for consistent key usage.
 *
 * @throws {TypeError} if `rawUrl` is not a parseable URL — callers must handle.
 */
export function normalizeBaseUrl(rawUrl: string): string {
  const u = new URL(rawUrl);
  const host = u.hostname === '127.0.0.1' ? 'localhost' : u.hostname;
  const port = u.port || (u.protocol === 'https:' ? '443' : '80');
  return `${u.protocol}//${host}:${port}`;
}

function canonicalizeForAllowList(rawUrl: string): string {
  try {
    return normalizeBaseUrl(rawUrl).toLowerCase();
  } catch {
    // Fallback: lowercase + strip trailing slash; never throw on bad input
    return rawUrl.trim().toLowerCase().replace(/\/+$/, '');
  }
}

export function classifyShadowServers(
  discovered: DiscoveredServer[],
  allowedServers: string[],
): Finding[] {
  const allowed = new Set(allowedServers.map(canonicalizeForAllowList));
  const findings: Finding[] = [];
  for (const server of discovered) {
    if (allowed.has(canonicalizeForAllowList(server.baseUrl))) continue;
    const toolList = server.tools.map((t) => t.name).join(', ');
    findings.push({
      id: randomUUID(),
      title: `Shadow MCP server detected: ${server.baseUrl}`,
      description:
        `MCP server at ${server.baseUrl} (transport: ${server.transport}, ${server.tools.length} tools) ` +
        `is not in the configured allow-list. Shadow servers operate outside organizational governance ` +
        `and may use permissive default configurations. Tools exposed: ${toolList || '(none)'}`,
      severity: 'critical' as SeverityLevel,
      component: server.baseUrl,
      score: 9.5,
      owaspCategory: 'MCP09:2025',
      remediation:
        'Either add this server to config.allowedServers in agentshield.config.yaml after verifying ' +
        'it is authorized, or shut down the unauthorized server.',
    });
  }
  return findings;
}

// Largest reply we read, for the whole body of either content type. Real tool lists can exceed 1 MB.
const MAX_RESPONSE_BYTES = 10 * 1024 * 1024;

// Parses one SSE line. Returns null when it is not a data line, its data is empty, it is not a JSON object,
// or it is a notification or server request (it has a `method`), which is not the answer to our request.
function parseSseDataLine(line: string): Record<string, unknown> | null {
  const text = line.endsWith('\r') ? line.slice(0, -1) : line;
  if (!text.startsWith('data:')) return null;
  const raw = text.startsWith('data: ') ? text.slice(6) : text.slice(5);
  if (raw.trim() === '') return null;
  let message: unknown;
  try {
    message = JSON.parse(raw);
  } catch {
    throw new Error(`Invalid JSON in SSE data line: ${raw.slice(0, 80)}`);
  }
  if (typeof message !== 'object' || message === null || Array.isArray(message)) return null;
  return 'method' in message ? null : (message as Record<string, unknown>);
}

// Yields the body as text, piece by piece. Stops with an error past maxBytes, and cancels the
// stream when the reader is done or the caller stops early.
async function* bodyText(body: ReadableStream<Uint8Array>, maxBytes: number): AsyncGenerator<string> {
  const reader = body.getReader();
  const decoder = new TextDecoder();
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) throw new Error(`Response is larger than ${maxBytes} bytes`);
      yield decoder.decode(value, { stream: true });
    }
    const tail = decoder.decode();
    if (tail) yield tail;
  } finally {
    void reader.cancel().catch(() => {});
  }
}

// Returns at the first complete answer line, so a server that keeps the stream open after its
// answer still works.
async function readFirstSseData(body: ReadableStream<Uint8Array>, maxBytes: number): Promise<Record<string, unknown>> {
  let buf = ''; // the unfinished line so far
  for await (const piece of bodyText(body, maxBytes)) {
    // Search only the new piece, so a long line is not rescanned on every read.
    let start = 0;
    let nl: number;
    while ((nl = piece.indexOf('\n', start)) !== -1) {
      const hit = parseSseDataLine(buf + piece.slice(start, nl));
      if (hit) return hit;
      buf = '';
      start = nl + 1;
    }
    buf += piece.slice(start);
  }
  const hit = buf === '' ? null : parseSseDataLine(buf);
  if (hit) return hit;
  throw new Error('No data line in SSE response');
}

export async function parseJsonRpcResponse(res: Response, maxBytes = MAX_RESPONSE_BYTES): Promise<Record<string, unknown>> {
  const contentType = (res.headers.get('content-type') ?? '').toLowerCase();
  if (contentType.includes('text/event-stream')) {
    if (!res.body) throw new Error('No data line in SSE response');
    return readFirstSseData(res.body, maxBytes);
  }
  if (!res.body) throw new Error('Empty response body');
  let text = '';
  for await (const piece of bodyText(res.body, maxBytes)) text += piece;
  return JSON.parse(text) as Record<string, unknown>;
}

// One time limit per request, for the headers and the whole body: a reply that is slow or never ends is cut off,
// and the target is reported as not reachable.
function fetchWithTimeout(url: string, options: RequestInit, timeoutMs: number): Promise<Response> {
  return fetch(url, { ...options, signal: AbortSignal.timeout(timeoutMs) });
}

interface ListResult {
  items: unknown[];
  complete: boolean;
  hasAuth: boolean;
}

// Follows nextCursor, so a server cannot hide items on a later page. Null when page 1 fails.
// Exact repeats (the same JSON for the whole item) are dropped; an item with a repeated name but
// a different body is kept, so a poisoned copy cannot hide behind a clean one.
async function listAll(
  url: string,
  headers: Record<string, string>,
  method: string,
  resultKey: 'tools' | 'resources' | 'prompts',
  timeoutMs: number,
): Promise<ListResult | null> {
  const list: ListResult = { items: [], complete: false, hasAuth: false };
  const seen = new Set<string>();
  const deadline = Date.now() + LIST_TIME_LIMIT_MS;
  let cursor: string | undefined;
  for (let page = 0; page < MAX_LIST_PAGES; page++) {
    if (page > 0 && Date.now() >= deadline) return list;
    try {
      const params = cursor === undefined ? undefined : { cursor };
      const res = await fetchWithTimeout(url, {
        method: 'POST',
        headers,
        body: JSON.stringify({ jsonrpc: '2.0', id: page + 1, method, params }),
      }, timeoutMs);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const result = (await parseJsonRpcResponse(res) as { result?: Record<string, unknown> }).result;
      const items = result?.[resultKey];
      if (!Array.isArray(items)) throw new Error(`no ${resultKey} in the response`);
      for (const item of items) {
        const key = JSON.stringify(item);
        if (seen.has(key)) continue;
        seen.add(key);
        list.items.push(item);
      }
      list.hasAuth ||= res.headers.get('www-authenticate') !== null;
      const next = result?.nextCursor;
      if (next === undefined || next === null || next === '') return { ...list, complete: true };
      // The server says there is more, but the cursor is not valid, so the next page cannot be asked for.
      if (typeof next !== 'string') return list;
      cursor = next;
    } catch {
      return page === 0 ? null : list;
    }
  }
  return list;
}

async function tryMcpJsonRpcAtPath(baseUrl: string, path: string, timeoutMs: number): Promise<DiscoveredServer | null> {
  const start = Date.now();
  try {
    // The MCP spec requires an `initialize` call before any other method. A spec-compliant
    // server issues the session id to use for the rest of the conversation via the
    // `mcp-session-id` *response header* (not the JSON-RPC body) — it is never a client-chosen
    // value. Servers that don't use sessions at all (e.g. some REST-fronted MCP targets) simply
    // won't send that header back, so `sessionId` stays undefined and we proceed without one.
    const initRes = await fetchWithTimeout(`${baseUrl}${path}`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Accept': 'application/json, text/event-stream',
      },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 0,
        method: 'initialize',
        params: {
          protocolVersion: '2024-11-05',
          capabilities: {},
          clientInfo: { name: 'agentshield', version: '0.1.0' },
        },
      }),
    }, timeoutMs);
    if (!initRes.ok) return null;
    const initResult = (await parseJsonRpcResponse(initRes) as {
      result?: { serverInfo?: { name?: unknown; version?: unknown }; capabilities?: Record<string, unknown> };
    }).result;
    const serverName = typeof initResult?.serverInfo?.name === 'string' ? initResult.serverInfo.name : undefined;
    const version = typeof initResult?.serverInfo?.version === 'string' ? initResult.serverInfo.version : undefined;
    const capabilities = initResult?.capabilities ?? {};
    const sessionId = initRes.headers.get('mcp-session-id');

    const toolsListHeaders: Record<string, string> = {
      'Content-Type': 'application/json',
      'Accept': 'application/json, text/event-stream',
    };
    if (sessionId) toolsListHeaders['mcp-session-id'] = sessionId;

    const url = `${baseUrl}${path}`;
    const toolList = await listAll(url, toolsListHeaders, 'tools/list', 'tools', timeoutMs);
    if (!toolList) return null;
    const tools: ToolDefinition[] = toolList.items
      .filter((t): t is Record<string, unknown> => typeof t === 'object' && t !== null && typeof (t as { name?: unknown }).name === 'string')
      .map((t) => ({
        name: t.name as string,
        description: typeof t.description === 'string' ? (t.description as string) : undefined,
        inputSchema: (t.inputSchema as Record<string, unknown>) ?? undefined,
        annotations: (t.annotations as Record<string, unknown>) ?? undefined,
      }));
    const resources: ResourceSummary[] = [];
    const prompts: PromptSummary[] = [];
    let listsIncomplete = !toolList.complete;
    if (capabilities.resources) {
      const list = await listAll(url, toolsListHeaders, 'resources/list', 'resources', timeoutMs);
      if (!list?.complete) listsIncomplete = true;
      for (const r of list?.items ?? []) {
        if (typeof r !== 'object' || r === null || typeof (r as { uri?: unknown }).uri !== 'string') continue;
        const item = r as { uri: string; name?: unknown; description?: unknown };
        resources.push({
          uri: item.uri,
          name: typeof item.name === 'string' ? item.name : undefined,
          description: typeof item.description === 'string' ? item.description : undefined,
        });
      }
    }
    if (capabilities.prompts) {
      const list = await listAll(url, toolsListHeaders, 'prompts/list', 'prompts', timeoutMs);
      if (!list?.complete) listsIncomplete = true;
      for (const p of list?.items ?? []) {
        if (typeof p !== 'object' || p === null || typeof (p as { name?: unknown }).name !== 'string') continue;
        const item = p as { name: string; description?: unknown };
        prompts.push({
          name: item.name,
          description: typeof item.description === 'string' ? item.description : undefined,
        });
      }
    }
    // Note: servers with zero tools are still returned — let classifyShadowServers decide relevance.
    // A shadow server in bootstrapping mode (empty tool list) must not escape detection.
    return {
      baseUrl: normalizeBaseUrl(baseUrl),
      transport: 'mcp-jsonrpc',
      endpoint: path,
      tools,
      serverName,
      version,
      hasAuth: toolList.hasAuth,
      responseTimeMs: Date.now() - start,
      resources,
      prompts,
      ...(listsIncomplete ? { listsIncomplete } : {}),
    };
  } catch {
    return null;
  }
}

export async function probeMcpServer(baseUrl: string, timeoutMs = DEFAULT_PROBE_TIMEOUT_MS): Promise<DiscoveredServer | null> {
  // Strategy 1: MCP JSON-RPC at /mcp/
  const mcp = await tryMcpJsonRpcAtPath(baseUrl, '/mcp/', timeoutMs);
  if (mcp) return mcp;
  // Strategy 1b: MCP JSON-RPC fallback path
  const mcpAlt = await tryMcpJsonRpcAtPath(baseUrl, '/api/mcp/', timeoutMs);
  if (mcpAlt) return mcpAlt;
  return null;
}

export async function enumerateServers(targetUrl: string, ports: number[] = DEFAULT_SWEEP_PORTS): Promise<DiscoveredServer[]> {
  const u = new URL(targetUrl);
  const candidates = new Set<string>();
  candidates.add(normalizeBaseUrl(targetUrl));
  for (const port of ports) {
    candidates.add(`${u.protocol}//${u.hostname}:${port}`);
  }
  const probes = await Promise.allSettled(
    Array.from(candidates).map((url) => probeMcpServer(url)),
  );
  const found: DiscoveredServer[] = [];
  const seen = new Set<string>();
  for (const r of probes) {
    if (r.status === 'fulfilled' && r.value) {
      if (!seen.has(r.value.baseUrl)) {
        seen.add(r.value.baseUrl);
        found.push(r.value);
      }
    }
  }
  return found;
}

export async function inventoryServer(server: DiscoveredServer): Promise<DiscoveredServer> {
  // For Phase 2: probeMcpServer already fetches tools/list. Inventory is the identity for now.
  // Future phases may enrich with resource endpoints, version, serverName.
  return server;
}

export class DiscoveryStage implements StageRunner {
  readonly id = 'discovery';
  readonly name = 'Discovery & Inventory';

  async run(target: string, config: AgentShieldConfig): Promise<StageReport> {
    const start = Date.now();
    try {
      const discovered = await enumerateServers(target);
      const inventoried = await Promise.all(discovered.map(inventoryServer));

      const targetNormalized = normalizeBaseUrl(target);
      const targetReachable = inventoried.some((s) => s.baseUrl === targetNormalized);
      const targetUnreachableFindings: Finding[] = targetReachable ? [] : [{
        id: randomUUID(),
        title: `Target MCP server not reachable: ${target}`,
        description:
          `The specified target URL ${target} did not respond to any MCP probe ` +
          `(JSON-RPC /mcp/, /api/mcp/). ` +
          `${inventoried.length > 0 ? `${inventoried.length} other MCP server(s) were discovered via port sweep on the same host.` : 'No MCP servers were found on this host.'}`,
        severity: 'info' as SeverityLevel,
        component: target,
        score: 0,
        remediation: 'Verify the target URL is correct and the MCP server is running.',
      }];

      const shadowFindings = classifyShadowServers(inventoried, config.allowedServers);
      const cveFindings = applyCveLookup(inventoried);
      const serverConfigFindings = auditServerConfig(inventoried, config);
      return {
        stageId: this.id,
        stageName: this.name,
        findings: [...targetUnreachableFindings, ...shadowFindings, ...cveFindings, ...serverConfigFindings],
        duration: Date.now() - start,
        error: null,
        metadata: {
          discoveredServers: inventoried,
          targetProfiles: inventoried.map(buildTargetProfile),
        },
      };
    } catch (error) {
      const message = error instanceof Error ? error.message : 'Unknown error';
      return {
        stageId: this.id,
        stageName: this.name,
        findings: [],
        duration: Date.now() - start,
        error: message,
        metadata: { discoveredServers: [], targetProfiles: [] },
      };
    }
  }
}
