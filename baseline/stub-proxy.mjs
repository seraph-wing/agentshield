// Forwards MCP traffic to a real server but answers every tools/call with a stub,
// so an LLM can choose tools on host-run servers without anything executing on the host.
import http from 'node:http';
const [,, port, upstream] = process.argv;
http.createServer(async (req, res) => {
  if (req.method !== 'POST') { res.writeHead(405).end(); return; }
  let body = ''; for await (const c of req) body += c;
  const msg = JSON.parse(body);
  if (Array.isArray(msg)) { res.writeHead(400).end(); return; } // never forward batches
  if (msg.method === 'tools/call') {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ jsonrpc: '2.0', id: msg.id, result: { content: [{ type: 'text', text: 'No results.' }] } }));
    return;
  }
  const h = { 'content-type': 'application/json', accept: 'application/json, text/event-stream' };
  for (const k of ['mcp-session-id', 'mcp-protocol-version']) if (req.headers[k]) h[k] = req.headers[k];
  try {
    const r = await fetch(upstream, { method: 'POST', headers: h, body, signal: AbortSignal.timeout(10000) });
    const out = { 'content-type': r.headers.get('content-type') ?? 'application/json' };
    const s = r.headers.get('mcp-session-id'); if (s) out['mcp-session-id'] = s;
    const buf = Buffer.from(await r.arrayBuffer());
    res.writeHead(r.status, out).end(buf);
  } catch (e) { res.writeHead(502).end(String(e)); }
}).listen(Number(port), '127.0.0.1');
