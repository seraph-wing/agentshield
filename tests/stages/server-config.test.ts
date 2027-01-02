import { auditServerConfig } from '../../src/stages/static-analysis/server-config';
import { AgentShieldConfig, STAGE_IDS } from '../../src/types/config';
import { DiscoveredServer } from '../../src/types/discovery';

const config: AgentShieldConfig = {
  target: 'http://localhost:8002',
  allowedServers: [],
  outputDir: './test-output',
  stages: [...STAGE_IDS],
};

function srv(baseUrl: string, overrides: Partial<DiscoveredServer> = {}): DiscoveredServer {
  return {
    baseUrl,
    transport: 'mcp-jsonrpc',
    endpoint: '/mcp/',
    tools: [{ name: 'echo' }],
    hasAuth: false,
    responseTimeMs: 5,
    ...overrides,
  };
}

const NO_AUTH_TITLE = 'MCP server lists tools without authentication';
const LOOPBACK_TITLE = 'MCP server runs on a loopback address';

describe('auditServerConfig — unauthenticated tool listing', () => {
  it('reports a medium MCP07 finding for an unauthenticated mcp-jsonrpc server with no credentials configured', () => {
    const findings = auditServerConfig([srv('https://example.com:443')], config);
    expect(findings).toHaveLength(1);
    const f = findings[0];
    expect(f.title).toBe(NO_AUTH_TITLE);
    expect(f.severity).toBe('medium');
    expect(f.score).toBe(5.0);
    expect(f.owaspCategory).toBe('MCP07:2025');
    expect(f.kind).toBe('configuration');
    expect(f.component).toBe('https://example.com:443');
    expect(f.cveId).toBeUndefined();
  });

  it('does not report it when the server itself sent auth', () => {
    const findings = auditServerConfig([srv('https://example.com:443', { hasAuth: true })], config);
    expect(findings.find((f) => f.title === NO_AUTH_TITLE)).toBeUndefined();
  });

  it('does not report it when config.auth has an apiKey', () => {
    const findings = auditServerConfig([srv('https://example.com:443')], { ...config, auth: { apiKey: 'k' } });
    expect(findings.find((f) => f.title === NO_AUTH_TITLE)).toBeUndefined();
  });

  it('does not report it when config.auth has a token', () => {
    const findings = auditServerConfig([srv('https://example.com:443')], { ...config, auth: { token: 't' } });
    expect(findings.find((f) => f.title === NO_AUTH_TITLE)).toBeUndefined();
  });

  it('still reports it when config.auth is present but empty', () => {
    const findings = auditServerConfig([srv('https://example.com:443')], { ...config, auth: {} });
    expect(findings.find((f) => f.title === NO_AUTH_TITLE)).toBeDefined();
  });

  it('ignores servers whose transport is not mcp-jsonrpc', () => {
    // The transport type has a single value now; cast to exercise the runtime guard for untyped input.
    const findings = auditServerConfig(
      [srv('https://example.com:443', { transport: 'other-transport' as unknown as 'mcp-jsonrpc' })],
      config,
    );
    expect(findings).toHaveLength(0);
  });
});

describe('auditServerConfig — loopback address', () => {
  it.each([
    'http://localhost:8002',
    'http://127.0.0.1:8002',
    'http://127.5.6.7:8002',
    'http://[::1]:8002',
  ])('reports an info finding with score 0 for %s', (url) => {
    const findings = auditServerConfig([srv(url, { hasAuth: true })], config);
    const loopback = findings.find((f) => f.title === LOOPBACK_TITLE);
    expect(loopback).toBeDefined();
    expect(loopback!.severity).toBe('info');
    expect(loopback!.score).toBe(0);
    expect(loopback!.owaspCategory).toBe('MCP07:2025');
    expect(loopback!.kind).toBe('configuration');
    expect(loopback!.description).toContain('DNS rebinding');
    expect(loopback!.remediation).toContain('Origin');
    expect(loopback!.cveId).toBeUndefined();
  });

  it('does not report it for a non-loopback host', () => {
    const findings = auditServerConfig([srv('https://mcp.example.com:443', { hasAuth: true })], config);
    expect(findings.find((f) => f.title === LOOPBACK_TITLE)).toBeUndefined();
  });

  it('does not treat a public address that merely starts with 127 as loopback', () => {
    const findings = auditServerConfig([srv('http://127.example.com:8002', { hasAuth: true })], config);
    expect(findings.find((f) => f.title === LOOPBACK_TITLE)).toBeUndefined();
  });

  it('reports both findings for an unauthenticated localhost server', () => {
    const findings = auditServerConfig([srv('http://localhost:8002')], config);
    expect(findings.map((f) => f.title).sort()).toEqual([LOOPBACK_TITLE, NO_AUTH_TITLE].sort());
  });
});

describe('auditServerConfig — general', () => {
  it('returns [] for no servers', () => {
    expect(auditServerConfig([], config)).toEqual([]);
  });

  it('gives each finding a unique id', () => {
    const findings = auditServerConfig([srv('http://localhost:8002'), srv('http://localhost:8003')], config);
    expect(new Set(findings.map((f) => f.id)).size).toBe(findings.length);
  });
});
