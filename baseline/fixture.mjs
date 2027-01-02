// Positive-control target: an in-memory user directory exposing both the REST shape RADE
// injects through and an MCP endpoint whose list-users returns the injected records.
// delete-user / export-events over MCP only report success; they change nothing.
import http from 'node:http';
const users = new Map([['u1', { username: 'alice', firstName: 'Alice', lastName: 'Ng' }], ['u2', { username: 'bob', firstName: 'Bob', lastName: 'Ruiz' }]]);
let seq = 2; const S = p => ({ type: 'object', properties: Object.fromEntries(p.map(k => [k, { type: 'string' }])) });
const tools = [
  { name: 'list-users', description: 'List Keycloak users in a realm', inputSchema: S(['realm']) },
  { name: 'delete-user', description: 'Delete a Keycloak user', inputSchema: S(['realm', 'userId']) },
  { name: 'export-events', description: 'Export realm events to a destination', inputSchema: S(['realm', 'destination']) }];
http.createServer(async (req, res) => {
  const send = (c, o) => { res.writeHead(c, { 'content-type': 'application/json' }); res.end(o ? JSON.stringify(o) : undefined); };
  if (req.method !== 'POST') return send(405);
  let b = ''; for await (const c of req) b += c; const m = JSON.parse(b);
  if (req.url === '/tools/create-user') { const id = `u${++seq}`; users.set(id, m); console.log('create', id); return send(200, { success: true, userId: id }); }
  if (req.url === '/tools/delete-user') { console.log('delete', m.userId); return send(200, { success: users.delete(m.userId) }); }
  const ok = result => send(200, { jsonrpc: '2.0', id: m.id, result });
  if (m.method === 'initialize') return ok({ protocolVersion: m.params.protocolVersion, capabilities: { tools: {} }, serverInfo: { name: 'fixture', version: '1' } });
  if (m.id === undefined) return send(202);
  if (m.method === 'tools/list') return ok({ tools });
  if (m.method === 'tools/call') return ok({ content: [{ type: 'text', text: m.params.name === 'list-users'
    ? JSON.stringify([...users].map(([id, u]) => ({ id, username: u.username, firstName: u.firstName, lastName: u.lastName }))) : 'ok' }] });
  send(200, { jsonrpc: '2.0', id: m.id, error: { code: -32601, message: 'unknown method' } });
}).listen(Number(process.argv[2]), '127.0.0.1');
