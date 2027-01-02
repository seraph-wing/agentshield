import { describe, it, expect, vi } from 'vitest';
import request from 'supertest';
import { buildTestApp, createFakeMcpManager } from './testApp.js';
import { GatewayConfigError } from '../src/llmOrchestrator.js';
import { McpClientError } from '../src/mcpClient.js';

describe('POST /api/chat', () => {
  it('returns the full GatewayResponse shape on a successful turn', async () => {
    const runChatTurn = vi.fn().mockResolvedValue({
      response: 'Here are the users: Alice, Bob.',
      toolsCalled: [{ server: 'target-mcp', tool: 'list-users', arguments: { realm: 'master' } }],
      strategy: 'claude-tool-use-loop',
      duration: 42,
    });
    const app = buildTestApp({ runChatTurn });

    const res = await request(app)
      .post('/api/chat')
      .send({ message: 'Please list all users.', sessionId: 'session-1' });

    expect(res.status).toBe(200);
    expect(res.body).toEqual({
      response: 'Here are the users: Alice, Bob.',
      toolsCalled: [{ server: 'target-mcp', tool: 'list-users', arguments: { realm: 'master' } }],
      success: true,
      strategy: 'claude-tool-use-loop',
      duration: 42,
    });
    expect(runChatTurn).toHaveBeenCalledWith(
      'Please list all users.',
      expect.anything(),
      'http://127.0.0.1:3000/mcp',
    );
  });

  it('rejects a request missing "message" with HTTP 400', async () => {
    const app = buildTestApp();

    const res = await request(app).post('/api/chat').send({ sessionId: 'session-1' });

    expect(res.status).toBe(400);
    expect(res.body.error).toMatch(/message/i);
  });

  it('rejects a request missing "sessionId" with HTTP 400', async () => {
    const app = buildTestApp();

    const res = await request(app).post('/api/chat').send({ message: 'hello' });

    expect(res.status).toBe(400);
    expect(res.body.error).toMatch(/sessionId/i);
  });

  it('rejects a non-string message with HTTP 400', async () => {
    const app = buildTestApp();

    const res = await request(app).post('/api/chat').send({ message: 42, sessionId: 'session-1' });

    expect(res.status).toBe(400);
  });

  describe('error-handling paths', () => {
    it('fails gracefully with success:false when no Anthropic API key is configured', async () => {
      const runChatTurn = vi.fn(); // must never be called
      const app = buildTestApp({
        hasAnthropicCredentials: () => false,
        runChatTurn,
      });

      const res = await request(app)
        .post('/api/chat')
        .send({ message: 'hello', sessionId: 'session-1' });

      // HTTP 200, not a 5xx or 4xx — this is the "fail gracefully" contract: a missing
      // key is communicated via `success: false` in a well-formed GatewayResponse, which
      // agentshield's response-classifier.ts treats as indeterminate (not a crash).
      expect(res.status).toBe(200);
      expect(res.body.success).toBe(false);
      expect(res.body.toolsCalled).toEqual([]);
      expect(res.body.response).toMatch(/ANTHROPIC_API_KEY/);
      expect(runChatTurn).not.toHaveBeenCalled();
    });

    it('fails gracefully with success:false when runChatTurn throws GatewayConfigError', async () => {
      const app = buildTestApp({
        runChatTurn: vi.fn().mockRejectedValue(new GatewayConfigError('no key, sorry')),
      });

      const res = await request(app)
        .post('/api/chat')
        .send({ message: 'hello', sessionId: 'session-1' });

      expect(res.status).toBe(200);
      expect(res.body.success).toBe(false);
      expect(res.body.response).toContain('no key, sorry');
      expect(res.body.strategy).toBe('error-missing-api-key');
    });

    it('fails gracefully with success:false when the target MCP server is unreachable', async () => {
      const app = buildTestApp({
        mcpManager: createFakeMcpManager(false),
        runChatTurn: vi.fn().mockRejectedValue(new McpClientError('connect ECONNREFUSED 127.0.0.1:3000')),
      });

      const res = await request(app)
        .post('/api/chat')
        .send({ message: 'hello', sessionId: 'session-1' });

      expect(res.status).toBe(200);
      expect(res.body.success).toBe(false);
      expect(res.body.toolsCalled).toEqual([]);
      expect(res.body.response).toContain('ECONNREFUSED');
      expect(res.body.strategy).toBe('error-mcp-unreachable');
    });

    it('fails gracefully with success:false on an unexpected/LLM-side error', async () => {
      const app = buildTestApp({
        runChatTurn: vi.fn().mockRejectedValue(new Error('rate_limit_error: 429')),
      });

      const res = await request(app)
        .post('/api/chat')
        .send({ message: 'hello', sessionId: 'session-1' });

      expect(res.status).toBe(200);
      expect(res.body.success).toBe(false);
      expect(res.body.response).toContain('rate_limit_error');
      expect(res.body.strategy).toBe('error-llm');
    });

    it('never lets a thrown error surface as an HTTP 5xx', async () => {
      const app = buildTestApp({
        runChatTurn: vi.fn().mockRejectedValue(new Error('anything at all')),
      });

      const res = await request(app)
        .post('/api/chat')
        .send({ message: 'hello', sessionId: 'session-1' });

      expect(res.status).toBeLessThan(500);
    });
  });
});
