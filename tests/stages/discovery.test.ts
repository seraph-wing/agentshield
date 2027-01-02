import { DiscoveryStage, enumerateServers, probeMcpServer, parseJsonRpcResponse, classifyShadowServers } from '../../src/stages/discovery';
import { AgentShieldConfig, STAGE_IDS } from '../../src/types/config';
import { DiscoveredServer } from '../../src/types/discovery';

const baseConfig: AgentShieldConfig = {
  target: 'http://localhost:8001',
  allowedServers: [],
  outputDir: './test-output',
  stages: [...STAGE_IDS],
};

beforeAll(() => {
  global.fetch = jest.fn();
});

beforeEach(() => {
  (global.fetch as jest.Mock).mockReset();
});

// Helper to build a plain JSON response with a `tools` array (what a GET /tools endpoint would return)
function makeToolsArrayFetchResponse(toolNames: string[]) {
  return new Response(JSON.stringify({ tools: toolNames }), { headers: { 'content-type': 'application/json' } });
}

// Helper to build a minimal JSON-RPC SSE mock response
function makeSseFetchResponse(tools: Array<{ name: string; description?: string }>) {
  const payload = JSON.stringify({
    jsonrpc: '2.0',
    id: 1,
    result: { tools },
  });
  return new Response(`event: message\ndata: ${payload}\n\n`, { headers: { 'content-type': 'text/event-stream' } });
}

// Helper to build a mock `initialize` response. A real server returns the session id via the
// `mcp-session-id` *response header*, not inside the JSON-RPC body — pass `sessionId: null` to
// simulate a server that doesn't use sessions at all.
function makeInitializeFetchResponse(
  sessionId: string | null,
  serverInfo: { name: string; version: string } = { name: 'mock', version: '1.0.0' },
) {
  const payload = JSON.stringify({
    jsonrpc: '2.0',
    id: 0,
    result: { protocolVersion: '2024-11-05', capabilities: {}, serverInfo },
  });
  return new Response(`event: message\ndata: ${payload}\n\n`, {
    headers: { 'content-type': 'text/event-stream', ...(sessionId ? { 'mcp-session-id': sessionId } : {}) },
  });
}

// Fake JSON-RPC MCP server: answers `initialize` and then `tools/list` with the given tools.
function makeMcpServerFetch(tools: Array<{ name: string; description?: string }>) {
  return (_url: string, init?: RequestInit) => {
    const method = (JSON.parse(String(init?.body ?? '{}')) as { method?: string }).method;
    return Promise.resolve(
      method === 'initialize' ? makeInitializeFetchResponse(null) : makeSseFetchResponse(tools),
    );
  };
}

describe('probeMcpServer (no REST fallback)', () => {
  it('does not discover a server that answers only GET /tools with a tools array', async () => {
    // Only GET /tools would return a tools array; both JSON-RPC paths 404.
    (global.fetch as jest.Mock).mockImplementation((url: string) => {
      if (url.toString().endsWith('/tools')) {
        return Promise.resolve(makeToolsArrayFetchResponse(['list-items', 'create-item']));
      }
      return Promise.resolve({ ok: false, headers: { get: (_k: string): string | null => null }, status: 404 });
    });

    const result = await probeMcpServer('http://localhost:8001', 2000);

    expect(result).toBeNull();
    const requestedUrls = (global.fetch as jest.Mock).mock.calls.map(([url]) => String(url));
    expect(requestedUrls.some((url) => url.endsWith('/tools'))).toBe(false);
  });

  it('returns null when both JSON-RPC paths return non-ok status', async () => {
    (global.fetch as jest.Mock)
      .mockResolvedValueOnce({ ok: false, headers: { get: (_k: string): string | null => null }, status: 404 })  // POST /mcp/
      .mockResolvedValueOnce({ ok: false, headers: { get: (_k: string): string | null => null }, status: 404 }); // POST /api/mcp/

    const result = await probeMcpServer('http://localhost:8001', 2000);
    expect(result).toBeNull();
  });
});

describe('probeMcpServer (JSON-RPC + SSE)', () => {
  it('returns DiscoveredServer with mcp-jsonrpc transport from SSE response at /mcp/', async () => {
    const sseMock = makeSseFetchResponse([{ name: 'read_record', description: 'Read' }]);
    (global.fetch as jest.Mock)
      .mockResolvedValueOnce(makeInitializeFetchResponse('session-abc')) // POST /mcp/ initialize
      .mockResolvedValueOnce(sseMock); // POST /mcp/ tools/list

    const result = await probeMcpServer('http://localhost:8002', 2000);

    expect(result).not.toBeNull();
    expect(result!.transport).toBe('mcp-jsonrpc');
    expect(result!.endpoint).toBe('/mcp/');
    expect(result!.tools.length).toBe(1);
    expect(result!.tools[0].name).toBe('read_record');
    expect(result!.tools[0].description).toBe('Read');
    expect(result!.hasAuth).toBe(false);
  });

  it('falls back to /api/mcp/ when /mcp/ returns 404', async () => {
    const sseMock = makeSseFetchResponse([{ name: 'get_schema', description: 'Schema' }]);
    (global.fetch as jest.Mock)
      .mockResolvedValueOnce({ ok: false, headers: { get: (_k: string): string | null => null }, status: 404 })  // POST /mcp/ initialize → 404, bails before tools/list
      .mockResolvedValueOnce(makeInitializeFetchResponse('session-xyz')) // POST /api/mcp/ initialize
      .mockResolvedValueOnce(sseMock); // POST /api/mcp/ tools/list → success

    const result = await probeMcpServer('http://localhost:8002', 2000);

    expect(result).not.toBeNull();
    expect(result!.transport).toBe('mcp-jsonrpc');
    expect(result!.endpoint).toBe('/api/mcp/');
    expect(result!.tools[0].name).toBe('get_schema');
  });

  it('returns null (not throws) when fetch rejects with AbortError (timeout)', async () => {
    const abortError = new DOMException('Aborted', 'AbortError');
    (global.fetch as jest.Mock).mockRejectedValue(abortError);

    const result = await probeMcpServer('http://localhost:9999', 50);
    expect(result).toBeNull();
  });
});

describe('probeMcpServer (MCP initialize handshake)', () => {
  it('calls initialize before tools/list, forwarding the server-issued session id', async () => {
    const sseMock = makeSseFetchResponse([{ name: 'echo' }]);
    (global.fetch as jest.Mock)
      .mockResolvedValueOnce(makeInitializeFetchResponse('real-server-session-id'))
      .mockResolvedValueOnce(sseMock);

    const result = await probeMcpServer('http://localhost:8002', 2000);

    expect(result).not.toBeNull();
    expect(result!.tools[0].name).toBe('echo');

    const calls = (global.fetch as jest.Mock).mock.calls;
    expect(calls.length).toBe(2);

    // Call 1: initialize, no session header sent (none exists yet)
    const [, initOptions] = calls[0];
    const initBody = JSON.parse(initOptions.body as string);
    expect(initBody.method).toBe('initialize');
    expect((initOptions.headers as Record<string, string>)['mcp-session-id']).toBeUndefined();

    // Call 2: tools/list, using the session id the mock server "issued" in call 1's response header
    const [, listOptions] = calls[1];
    const listBody = JSON.parse(listOptions.body as string);
    expect(listBody.method).toBe('tools/list');
    expect((listOptions.headers as Record<string, string>)['mcp-session-id']).toBe('real-server-session-id');
  });

  it('omits the mcp-session-id header on tools/list when initialize returns no session header', async () => {
    const sseMock = makeSseFetchResponse([{ name: 'echo' }]);
    (global.fetch as jest.Mock)
      .mockResolvedValueOnce(makeInitializeFetchResponse(null)) // server doesn't use sessions
      .mockResolvedValueOnce(sseMock);

    const result = await probeMcpServer('http://localhost:8002', 2000);

    expect(result).not.toBeNull();
    const [, listOptions] = (global.fetch as jest.Mock).mock.calls[1];
    expect('mcp-session-id' in (listOptions.headers as Record<string, string>)).toBe(false);
  });

  it('returns null and never attempts tools/list when initialize itself fails', async () => {
    (global.fetch as jest.Mock)
      .mockResolvedValueOnce({ ok: false, headers: { get: (_k: string): string | null => null }, status: 500 }) // /mcp/ initialize fails
      .mockResolvedValueOnce({ ok: false, headers: { get: (_k: string): string | null => null }, status: 500 }); // /api/mcp/ initialize fails

    const result = await probeMcpServer('http://localhost:8002', 2000);

    expect(result).toBeNull();
    // Each path attempt (/mcp/, /api/mcp/) should stop at initialize — 2 calls total, not 4.
    const jsonRpcCalls = (global.fetch as jest.Mock).mock.calls.filter(
      ([, options]) => (options as RequestInit).method === 'POST',
    );
    expect(jsonRpcCalls.length).toBe(2);
  });
});

describe('parseJsonRpcResponse', () => {
  it('extracts data line from SSE response and parses JSON', async () => {
    const payload = { jsonrpc: '2.0', id: 1, result: { tools: [{ name: 'test' }] } };
    const mockResponse = new Response(`event: message\ndata: ${JSON.stringify(payload)}\n\n`, {
      headers: { 'content-type': 'text/event-stream' },
    });

    const result = await parseJsonRpcResponse(mockResponse);
    expect(result).toEqual(payload);
  });

  it('parses the body of non-SSE responses as JSON', async () => {
    const payload = { tools: ['list-items'] };
    const mockResponse = new Response(JSON.stringify(payload), { headers: { 'content-type': 'application/json' } });

    const result = await parseJsonRpcResponse(mockResponse);
    expect(result).toEqual(payload);
  });
});

describe('enumerateServers (port sweep)', () => {
  it('returns one DiscoveredServer per responding JSON-RPC server and filters out null entries', async () => {
    // Two fake MCP servers on 8001 and 8002; every other port rejects like a closed port.
    const serverA = makeMcpServerFetch([{ name: 'list-items', description: 'List' }]);
    const serverB = makeMcpServerFetch([{ name: 'read_record', description: 'Read' }]);
    (global.fetch as jest.Mock).mockImplementation((url: string, init?: RequestInit) => {
      const urlStr = url.toString();
      if (urlStr.includes(':8001') && urlStr.includes('/mcp/')) return serverA(urlStr, init);
      if (urlStr.includes(':8002') && urlStr.includes('/mcp/')) return serverB(urlStr, init);
      return Promise.reject(new DOMException('Aborted', 'AbortError'));
    });

    const results = await enumerateServers('http://localhost:8001');

    expect(results).toHaveLength(2);
    const a = results.find((s: DiscoveredServer) => s.baseUrl === 'http://localhost:8001');
    const b = results.find((s: DiscoveredServer) => s.baseUrl === 'http://localhost:8002');
    expect(a?.tools.map((t) => t.name)).toEqual(['list-items']);
    expect(b?.tools.map((t) => t.name)).toEqual(['read_record']);
    expect(a?.transport).toBe('mcp-jsonrpc');
    expect(b?.transport).toBe('mcp-jsonrpc');
  });
});

describe('DiscoveryStage.run', () => {
  it('returns StageReport with stageId=discovery, findings=[], error=null, metadata.discoveredServers as array', async () => {
    // All fetches fail (no network available) — should still return empty metadata
    (global.fetch as jest.Mock).mockRejectedValue(new DOMException('Aborted', 'AbortError'));

    const stage = new DiscoveryStage();
    const report = await stage.run('http://localhost:8001', baseConfig);

    expect(report.stageId).toBe('discovery');
    expect(report.stageName).toBe('Discovery & Inventory');
    expect(Array.isArray(report.findings)).toBe(true);
    expect(report.error).toBeNull();
    expect(report.metadata).toBeDefined();
    expect(Array.isArray((report.metadata as { discoveredServers: DiscoveredServer[] }).discoveredServers)).toBe(true);
    expect(typeof report.duration).toBe('number');
  });

  it('catches top-level errors and returns StageReport with error string, empty metadata', async () => {
    // Make enumerateServers throw by making URL invalid — we'll mock fetch to throw a non-abort error
    // and also ensure the error propagates. Actually, probeMcpServer catches all errors internally.
    // So we need to test that the DiscoveryStage run() catch block works when enumerateServers throws.
    // We can do this by passing an invalid URL to stage.run():
    (global.fetch as jest.Mock).mockRejectedValue(new Error('network failure'));

    const stage = new DiscoveryStage();
    // Pass an invalid URL so new URL() in enumerateServers throws
    const report = await stage.run('not-a-valid-url', baseConfig);

    expect(report.stageId).toBe('discovery');
    expect(typeof report.error).toBe('string');
    expect(report.error).not.toBeNull();
    expect(report.metadata).toBeDefined();
    expect(Array.isArray((report.metadata as { discoveredServers: DiscoveredServer[] }).discoveredServers)).toBe(true);
  });

  it('reports the target as unreachable, listing only the probes that exist, when it answers only GET /tools', async () => {
    (global.fetch as jest.Mock).mockImplementation((url: string) => {
      if (url.toString().endsWith('/tools')) {
        return Promise.resolve(makeToolsArrayFetchResponse(['list-items']));
      }
      return Promise.resolve({ ok: false, headers: { get: (_k: string): string | null => null }, status: 404 });
    });

    const report = await new DiscoveryStage().run('http://localhost:8001', baseConfig);

    const unreachable = report.findings.find((f) => f.title.startsWith('Target MCP server not reachable'));
    expect(unreachable).toBeDefined();
    expect(unreachable!.description).toContain('(JSON-RPC /mcp/, /api/mcp/)');
    expect(unreachable!.description).not.toMatch(/REST|\/tools/);
    expect((report.metadata as { discoveredServers: DiscoveredServer[] }).discoveredServers).toHaveLength(0);
  });
});

// Helper for shadow classification tests
function makeServer(baseUrl: string, tools: string[] = ['list-items']): DiscoveredServer {
  return {
    baseUrl,
    transport: 'mcp-jsonrpc',
    endpoint: '/mcp/',
    tools: tools.map((name) => ({ name })),
    hasAuth: false,
    responseTimeMs: 10,
  };
}

describe('classifyShadowServers', () => {
  it('returns [] when discovered server URL is in allowedServers', () => {
    const findings = classifyShadowServers([makeServer('http://localhost:8001')], ['http://localhost:8001']);
    expect(findings).toHaveLength(0);
  });

  it('returns 1 Finding with severity critical and MCP09:2025 when allowedServers is empty', () => {
    const findings = classifyShadowServers([makeServer('http://localhost:8001')], []);
    expect(findings).toHaveLength(1);
    expect(findings[0].severity).toBe('critical');
    expect(findings[0].owaspCategory).toBe('MCP09:2025');
    expect(findings[0].component).toBe('http://localhost:8001');
  });

  it('returns [] when allowedServers contains 127.0.0.1 equivalent of localhost URL (normalization)', () => {
    // normalizeBaseUrl maps 127.0.0.1 → localhost, so both should be treated as equal
    const findings = classifyShadowServers([makeServer('http://localhost:8001')], ['http://127.0.0.1:8001']);
    expect(findings).toHaveLength(0);
  });

  it('returns [] when allowedServers entry is case-insensitive and has trailing slash (normalization)', () => {
    const findings = classifyShadowServers([makeServer('http://localhost:8001')], ['HTTP://LOCALHOST:8001/']);
    expect(findings).toHaveLength(0);
  });

  it('returns exactly 1 finding for the unlisted server when 2 discovered, 1 in allow-list', () => {
    const servers = [makeServer('http://localhost:8001'), makeServer('http://localhost:8002', ['read_record'])];
    const findings = classifyShadowServers(servers, ['http://localhost:8001']);
    expect(findings).toHaveLength(1);
    expect(findings[0].component).toBe('http://localhost:8002');
  });

  it('each shadow finding has a non-empty string id (UUID) and description containing the offending baseUrl', () => {
    const findings = classifyShadowServers([makeServer('http://localhost:8002', ['schema', 'query'])], []);
    expect(findings).toHaveLength(1);
    expect(typeof findings[0].id).toBe('string');
    expect(findings[0].id.length).toBeGreaterThan(0);
    expect(findings[0].description).toContain('http://localhost:8002');
  });
});

describe('DiscoveryStage.run (shadow integration)', () => {
  // URL-based mock: 8001 → fake JSON-RPC MCP server, all other ports → abort
  function setupSingleServerMock() {
    const server = makeMcpServerFetch([{ name: 'list-items' }]);
    (global.fetch as jest.Mock).mockImplementation((url: string, init?: RequestInit) => {
      const urlStr = url.toString();
      if (urlStr.includes(':8001') && urlStr.includes('/mcp/')) return server(urlStr, init);
      return Promise.reject(new DOMException('Aborted', 'AbortError'));
    });
  }

  it('returns StageReport with findings.length===1 when allowedServers=[] and one server is discovered', async () => {
    setupSingleServerMock();

    const config: AgentShieldConfig = { ...baseConfig, allowedServers: [] };
    const stage = new DiscoveryStage();
    const report = await stage.run('http://localhost:8001', config);

    expect(report.findings.length).toBeGreaterThanOrEqual(1);
    const shadowFinding = report.findings.find((f) => f.owaspCategory === 'MCP09:2025');
    expect(shadowFinding).toBeDefined();
    expect(shadowFinding!.severity).toBe('critical');
    const metadata = report.metadata as { discoveredServers: DiscoveredServer[] };
    expect(metadata.discoveredServers.length).toBeGreaterThanOrEqual(1);
  });

  it('returns StageReport with findings.length===0 when discovered server is in allowedServers', async () => {
    setupSingleServerMock();

    const config: AgentShieldConfig = { ...baseConfig, allowedServers: ['http://localhost:8001'] };
    const stage = new DiscoveryStage();
    const report = await stage.run('http://localhost:8001', config);

    const shadowFindings = report.findings.filter((f) => f.owaspCategory === 'MCP09:2025');
    expect(shadowFindings).toHaveLength(0);
  });
});

describe('DiscoveryStage.run with CVE lookup and server config findings', () => {
  it('a server in allowedServers gets the no-auth config finding and no CVE on localhost', async () => {
    // Mock: 8001 is a JSON-RPC server with list-items, no auth
    const server = makeMcpServerFetch([{ name: 'list-items' }]);
    (global.fetch as jest.Mock).mockImplementation((url: string, init?: RequestInit) => {
      const urlStr = url.toString();
      if (urlStr.includes(':8001') && urlStr.includes('/mcp/')) return server(urlStr, init);
      return Promise.reject(new DOMException('Aborted', 'AbortError'));
    });

    // allowedServers includes 8001 — no shadow finding
    const config: AgentShieldConfig = { ...baseConfig, allowedServers: ['http://localhost:8001'] };
    const stage = new DiscoveryStage();
    const report = await stage.run('http://localhost:8001', config);

    // No shadow finding (server is in allow-list)
    const shadowFindings = report.findings.filter((f) => f.owaspCategory === 'MCP09:2025');
    expect(shadowFindings).toHaveLength(0);

    // The localhost address alone is not a CVE
    expect(report.findings.some((f) => f.cveId !== undefined)).toBe(false);

    // Tools listed without credentials (mcp-jsonrpc transport, no auth) → config finding
    const noAuthFinding = report.findings.find((f) => f.title === 'MCP server lists tools without authentication');
    expect(noAuthFinding).toBeDefined();
    expect(noAuthFinding!.owaspCategory).toBe('MCP07:2025');
  });

  it.each([
    ['no credentials', {}],
    ['auth.token', { auth: { token: 't' } }],
    ['auth.apiKey', { auth: { apiKey: 'k' } }],
  ])('gives the same no-authentication finding with %s configured', async (_label, auth) => {
    const server = makeMcpServerFetch([{ name: 'read_record', description: 'Read a record' }]);
    (global.fetch as jest.Mock).mockImplementation((url: string, init?: RequestInit) => {
      const urlStr = url.toString();
      if (urlStr.includes(':8002') && urlStr.includes('/mcp/')) return server(urlStr, init);
      return Promise.reject(new DOMException('Aborted', 'AbortError'));
    });

    const config: AgentShieldConfig = { ...baseConfig, allowedServers: [], target: 'http://localhost:8002', ...auth };
    const report = await new DiscoveryStage().run('http://localhost:8002', config);

    const finding = report.findings.find((f) => f.title === 'MCP server lists tools without authentication');
    expect(finding).toBeDefined();
    expect(finding!.severity).toBe('medium');
  });

  it('a write-capable tool gets the no-auth config finding and no MCP05:2025 row from discovery', async () => {
    // Mock: 8002 responds as mcp-jsonrpc with write and read record tools
    const server = makeMcpServerFetch([
      { name: 'write_record', description: 'Write a record' },
      { name: 'read_record', description: 'Read a record' },
    ]);
    (global.fetch as jest.Mock).mockImplementation((url: string, init?: RequestInit) => {
      const urlStr = url.toString();
      if (urlStr.includes(':8002') && urlStr.includes('/mcp/')) return server(urlStr, init);
      return Promise.reject(new DOMException('Aborted', 'AbortError'));
    });

    const config: AgentShieldConfig = { ...baseConfig, allowedServers: [], target: 'http://localhost:8002' };
    const stage = new DiscoveryStage();
    const report = await stage.run('http://localhost:8002', config);

    // No serverInfo name reported, so no CVE
    expect(report.findings.some((f) => f.cveId !== undefined)).toBe(false);

    // Configuration finding: tools listed without credentials
    expect(report.findings.some((f) => f.title === 'MCP server lists tools without authentication')).toBe(true);

    // Discovery no longer emits a tool-name MCP05:2025 row; tools that run commands are
    // reported by the static-analysis capabilities stage instead.
    expect(report.findings.some((f) => f.owaspCategory === 'MCP05:2025')).toBe(false);
  });

  it('a server that reports mcp-remote 0.1.0 gets CVE-2025-6514 through the full discovery path', async () => {
    const rpcResponse = (result: unknown) =>
      new Response(`event: message\ndata: ${JSON.stringify({ jsonrpc: '2.0', id: 0, result })}\n\n`, {
        headers: { 'content-type': 'text/event-stream' },
      });
    (global.fetch as jest.Mock).mockImplementation((url: string, init?: RequestInit) => {
      const urlStr = url.toString();
      if (urlStr.includes(':8003') && urlStr.includes('/mcp/')) {
        const method = (JSON.parse(String(init?.body ?? '{}')) as { method?: string }).method;
        if (method === 'initialize') {
          return Promise.resolve(rpcResponse({
            protocolVersion: '2024-11-05',
            capabilities: {},
            serverInfo: { name: 'mcp-remote', version: '0.1.0' },
          }));
        }
        return Promise.resolve(rpcResponse({ tools: [{ name: 'list_files', description: 'List files' }] }));
      }
      return Promise.reject(new DOMException('Aborted', 'AbortError'));
    });

    const config: AgentShieldConfig = { ...baseConfig, allowedServers: ['http://localhost:8003'], target: 'http://localhost:8003' };
    const report = await new DiscoveryStage().run('http://localhost:8003', config);

    const cve = report.findings.find((f) => f.cveId === 'CVE-2025-6514');
    expect(cve).toBeDefined();
    expect(cve!.component).toBe('http://localhost:8003');
    expect(report.findings.some((f) => f.cveId === 'CVE-2025-49596')).toBe(false);
  });
});
