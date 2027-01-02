import { describe, it, expect, vi } from 'vitest';
import net from 'node:net';
import type { AddressInfo } from 'node:net';
import request from 'supertest';
import { buildTestApp } from './testApp.js';

// Raw request over a socket, so the test can send no Host header at all (supertest always
// sets one). HTTP/1.0 is used because Node's HTTP/1.1 parser answers a missing Host with 400
// before Express runs; the guard must refuse it too.
function rawGetWithoutHost(app: ReturnType<typeof buildTestApp>, path: string): Promise<{ status: number }> {
  return new Promise((resolve, reject) => {
    const server = app.listen(0, '127.0.0.1', () => {
      const { port } = server.address() as AddressInfo;
      const socket = net.connect(port, '127.0.0.1', () => socket.write(`GET ${path} HTTP/1.0\r\n\r\n`));
      let data = '';
      socket.on('data', (chunk) => (data += chunk));
      socket.on('error', (err) => {
        server.close();
        reject(err);
      });
      socket.on('end', () => {
        server.close();
        resolve({ status: Number(data.split(' ')[1]) });
      });
    });
  });
}

describe('Host header guard (DNS rebinding)', () => {
  it('refuses a foreign Host on GET /api/status with 403', async () => {
    const app = buildTestApp();

    const res = await request(app).get('/api/status').set('Host', 'attacker.example');

    expect(res.status).toBe(403);
    expect(res.body.error).toMatch(/localhost/);
  });

  it('refuses a foreign Host on POST /api/chat with 403 and never runs the chat turn', async () => {
    const runChatTurn = vi.fn();
    const app = buildTestApp({ runChatTurn });

    const res = await request(app)
      .post('/api/chat')
      .set('Host', 'attacker.example:8005')
      .send({ message: 'hello', sessionId: 'session-1' });

    expect(res.status).toBe(403);
    expect(runChatTurn).not.toHaveBeenCalled();
  });

  it('refuses a lookalike host name that only starts with localhost', async () => {
    const app = buildTestApp();

    const res = await request(app).get('/api/status').set('Host', 'localhost.attacker.example');

    expect(res.status).toBe(403);
  });

  it.each(['localhost:8005', '127.0.0.1:8005', '[::1]:8005', 'localhost', '127.0.0.1', '[::1]'])(
    'accepts Host %s',
    async (host) => {
      const app = buildTestApp();

      const res = await request(app).get('/api/status').set('Host', host);

      expect(res.status).toBe(200);
    },
  );

  it('refuses a request with no Host header at all', async () => {
    const app = buildTestApp();

    const res = await rawGetWithoutHost(app, '/api/status');

    expect(res.status).toBe(403);
  });
});
