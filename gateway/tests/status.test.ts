import { describe, it, expect } from 'vitest';
import request from 'supertest';
import { buildTestApp, createFakeMcpManager } from './testApp.js';

describe('GET /api/status', () => {
  it('returns the {services: {...}} shape with all-true when everything is healthy', async () => {
    const app = buildTestApp({
      mcpManager: createFakeMcpManager(true),
      hasAnthropicCredentials: () => true,
    });

    const res = await request(app).get('/api/status');

    expect(res.status).toBe(200);
    expect(res.body).toEqual({
      services: { llm: true, mcpTarget: true, overall: true },
    });
  });

  it('reports llm: false when no Anthropic credentials are configured', async () => {
    const app = buildTestApp({
      mcpManager: createFakeMcpManager(true),
      hasAnthropicCredentials: () => false,
    });

    const res = await request(app).get('/api/status');

    expect(res.status).toBe(200);
    expect(res.body.services.llm).toBe(false);
    // Per the consumer contract (gateway-client.ts getDownServices / checkGatewayReachable),
    // any non-"overall" key that is false marks that service as degraded.
    expect(res.body.services.overall).toBe(false);
  });

  it('reports mcpTarget: false when the target MCP server is unreachable', async () => {
    const app = buildTestApp({
      mcpManager: createFakeMcpManager(false),
      hasAnthropicCredentials: () => true,
    });

    const res = await request(app).get('/api/status');

    expect(res.status).toBe(200);
    expect(res.body.services.mcpTarget).toBe(false);
    expect(res.body.services.overall).toBe(false);
  });

  it('never fails the request itself even when every backend is down', async () => {
    const app = buildTestApp({
      mcpManager: createFakeMcpManager(false),
      hasAnthropicCredentials: () => false,
    });

    const res = await request(app).get('/api/status');

    expect(res.status).toBe(200);
    expect(res.body.services).toEqual({ llm: false, mcpTarget: false, overall: false });
  });
});
