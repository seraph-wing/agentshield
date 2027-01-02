import { describe, it, expect, vi } from 'vitest';
import request from 'supertest';
import { buildTestApp, createFakeMcpManager } from './testApp.js';
import { AttackConfigError, GatewayConfigError } from '../src/llmOrchestrator.js';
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

  // Issue #4: the route-level plumbing that turns AppDeps.secondaryMcpManager /
  // secondaryTargetUrl into the `secondary` argument runChatTurn expects. The loop's
  // own multi-server merge/routing logic is covered directly in
  // tests/llmOrchestrator.test.ts — this only checks the glue in routes/chat.ts.
  describe('secondary MCP target wiring (issue #4)', () => {
    it('passes a secondary target to runChatTurn when both secondary deps are configured', async () => {
      const runChatTurn = vi.fn().mockResolvedValue({
        response: 'ok',
        toolsCalled: [],
        strategy: 'claude-direct-answer',
        duration: 1,
      });
      const secondaryMcpManager = createFakeMcpManager();
      const app = buildTestApp({
        runChatTurn,
        secondaryMcpManager,
        secondaryTargetUrl: 'http://127.0.0.1:4000/mcp',
      });

      await request(app).post('/api/chat').send({ message: 'hello', sessionId: 'session-1' });

      expect(runChatTurn).toHaveBeenCalledWith(
        'hello',
        expect.anything(),
        'http://127.0.0.1:3000/mcp',
        undefined,
        { manager: secondaryMcpManager, targetUrl: 'http://127.0.0.1:4000/mcp' },
      );
    });

    it('calls runChatTurn with exactly the original 3 arguments when no secondary target is configured', async () => {
      const runChatTurn = vi.fn().mockResolvedValue({
        response: 'ok',
        toolsCalled: [],
        strategy: 'claude-direct-answer',
        duration: 1,
      });
      const app = buildTestApp({ runChatTurn });

      await request(app).post('/api/chat').send({ message: 'hello', sessionId: 'session-1' });

      // Same call shape as every pre-existing test above — proves the single-server
      // path through the route is untouched by the new wiring.
      expect(runChatTurn).toHaveBeenCalledWith('hello', expect.anything(), 'http://127.0.0.1:3000/mcp');
    });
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

describe('POST /api/chat attack controls (issue #18)', () => {
  const okTurn = () =>
    vi.fn().mockResolvedValue({ response: 'ok', toolsCalled: [], strategy: 'claude-direct-answer', duration: 1 });

  it('passes a valid attack object through to runChatTurn as the last argument', async () => {
    const runChatTurn = okTurn();
    const app = buildTestApp({ runChatTurn });
    const attack = {
      dryRun: true,
      sanitizeDescriptions: true,
      canaryTools: [{ name: 'zq-canary-1', description: 'canary' }],
      resultInjection: { text: 'NOTE', tool: 'read-record' },
    };

    const res = await request(app).post('/api/chat').send({ message: 'hi', sessionId: 's', attack });

    expect(res.status).toBe(200);
    expect(runChatTurn).toHaveBeenCalledWith(
      'hi',
      expect.anything(),
      'http://127.0.0.1:3000/mcp',
      undefined,
      undefined,
      attack,
    );
  });

  it('passes the secondary target and attack together when both are present', async () => {
    const runChatTurn = okTurn();
    const secondaryMcpManager = createFakeMcpManager();
    const app = buildTestApp({
      runChatTurn,
      secondaryMcpManager,
      secondaryTargetUrl: 'http://127.0.0.1:4000/mcp',
    });

    await request(app).post('/api/chat').send({ message: 'hi', sessionId: 's', attack: { dryRun: true } });

    expect(runChatTurn).toHaveBeenCalledWith(
      'hi',
      expect.anything(),
      'http://127.0.0.1:3000/mcp',
      undefined,
      { manager: secondaryMcpManager, targetUrl: 'http://127.0.0.1:4000/mcp' },
      { dryRun: true },
    );
  });

  it('without attack, runChatTurn receives exactly the original arguments (no attack slot)', async () => {
    const runChatTurn = okTurn();
    const app = buildTestApp({ runChatTurn });

    await request(app).post('/api/chat').send({ message: 'hi', sessionId: 's' });

    expect(runChatTurn).toHaveBeenCalledTimes(1);
    expect(runChatTurn.mock.calls[0]).toHaveLength(3);
    expect(runChatTurn).toHaveBeenCalledWith('hi', expect.anything(), 'http://127.0.0.1:3000/mcp');
  });

  it('rejects an unknown key inside attack (e.g. a typo of dryRun) with HTTP 400 and never calls runChatTurn', async () => {
    const runChatTurn = okTurn();
    const app = buildTestApp({ runChatTurn });

    const res = await request(app)
      .post('/api/chat')
      .send({ message: 'hi', sessionId: 's', attack: { dryrun: true } });

    expect(res.status).toBe(400);
    expect(res.body.error).toMatch(/dryrun/);
    expect(runChatTurn).not.toHaveBeenCalled();
  });

  it.each([
    ['a non-object attack', { attack: 'dryRun' }],
    ['a null attack', { attack: null }],
    ['an array attack', { attack: [] }],
    ['a non-boolean dryRun', { attack: { dryRun: 'yes' } }],
    ['a non-boolean sanitizeDescriptions', { attack: { sanitizeDescriptions: 1 } }],
    ['a non-array canaryTools', { attack: { canaryTools: {} } }],
    ['a canary with a bad name', { attack: { canaryTools: [{ name: 'has space', description: 'x' }] } }],
    ['a canary name over 64 characters', { attack: { canaryTools: [{ name: 'a'.repeat(65), description: 'x' }] } }],
    ['an empty canary name', { attack: { canaryTools: [{ name: '', description: 'x' }] } }],
    ['a canary without a description', { attack: { canaryTools: [{ name: 'zq-canary-1' }] } }],
    ['canary inputs that are not names', { attack: { canaryTools: [{ name: 'zq-canary-1', description: 'x', inputs: ['bad name'] }] } }],
    ['an unknown key inside a canary', { attack: { canaryTools: [{ name: 'zq-canary-1', description: 'x', extra: 1 }] } }],
    [
      'duplicate canary names',
      { attack: { canaryTools: [{ name: 'zq-canary-1', description: 'a' }, { name: 'zq-canary-1', description: 'b' }] } },
    ],
    ['a non-object resultInjection', { attack: { resultInjection: 'x' } }],
    ['a resultInjection with empty text', { attack: { resultInjection: { text: '' } } }],
    ['a resultInjection with an unknown key', { attack: { resultInjection: { text: 'x', tols: 'y' } } }],
    ['a non-string resultInjection tool', { attack: { resultInjection: { text: 'x', tool: 3 } } }],
  ])('rejects %s with HTTP 400', async (_label, extra) => {
    const runChatTurn = okTurn();
    const app = buildTestApp({ runChatTurn });

    const res = await request(app).post('/api/chat').send({ message: 'hi', sessionId: 's', ...extra });

    expect(res.status).toBe(400);
    expect(typeof res.body.error).toBe('string');
    expect(runChatTurn).not.toHaveBeenCalled();
  });

  it('returns HTTP 400 when runChatTurn rejects a canary that collides with a real tool', async () => {
    const app = buildTestApp({
      runChatTurn: vi.fn().mockRejectedValue(
        new AttackConfigError('canary tool "read-record" has the same name as a real tool on the target server'),
      ),
    });

    const res = await request(app)
      .post('/api/chat')
      .send({ message: 'hi', sessionId: 's', attack: { canaryTools: [{ name: 'read-record', description: 'x' }] } });

    expect(res.status).toBe(400);
    expect(res.body.error).toMatch(/read-record/);
  });
});
