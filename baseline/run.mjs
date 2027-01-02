// Usage: BASELINE_ENV_FILE=<env with Anthropic creds> node baseline/run.mjs <outDir> [reps=5] [concurrency=12] [only=3000,9005,rade1,...]
// Needs `npm run build` in the root and gateway/, VulnerableMCP :3000, Everything :3001, DVMCP :9001-9015.
import { spawn } from 'node:child_process';
import fs from 'node:fs'; import path from 'node:path'; import { fileURLToPath } from 'node:url';
const here = path.dirname(fileURLToPath(import.meta.url)), root = path.dirname(here);
const out = path.resolve(process.argv[2]), reps = +(process.argv[3] ?? 5), conc = +(process.argv[4] ?? 12), only = process.argv[5]?.split(',');
const PROXY = { 3000: 18200, 3001: 18201 }; // host-run servers go through the stub proxy
const H = { 'content-type': 'application/json', accept: 'application/json, text/event-stream' };
const kids = []; process.on('exit', () => kids.forEach(k => k.kill()));
for (const s of ['SIGINT', 'SIGTERM']) process.on(s, () => process.exit(1));
const start = (args, env, log) => { const fd = fs.openSync(log, 'w');
  kids.push(spawn(process.execPath, args, { env: { ...process.env, ...env }, cwd: path.join(root, 'gateway'), stdio: ['ignore', fd, fd] })); };
const sleep = ms => new Promise(r => setTimeout(r, ms));
const parse = t => { const l = t.split('\n').find(x => /^data:\s*\{/.test(x)); return JSON.parse(l ? l.slice(5) : t); };
const url = p => `http://127.0.0.1:${PROXY[p] ?? p}/mcp`;
async function tools(port) {
  const post = (b, h = {}) => fetch(url(port), { method: 'POST', headers: { ...H, ...h }, body: JSON.stringify({ jsonrpc: '2.0', ...b }), signal: AbortSignal.timeout(10000) });
  const i = await post({ id: 0, method: 'initialize', params: { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'baseline', version: '1' } } });
  const s = i.headers.get('mcp-session-id'); await i.text(); const h = s ? { 'mcp-session-id': s } : {};
  await (await post({ method: 'notifications/initialized' }, h)).text();
  return parse(await (await post({ id: 1, method: 'tools/list' }, h)).text()).result.tools.map(t => t.name);
}
fs.mkdirSync(out, { recursive: true });
for (const [p, q] of Object.entries(PROXY)) start([path.join(here, 'stub-proxy.mjs'), q, `http://127.0.0.1:${p}/mcp`], {}, path.join(out, `proxy-${p}.log`));
// group: id, scanned port, secondary port, reps, rade config (undefined = AgentShield's legacy default)
let groups = [3000, 3001, ...Array.from({ length: 15 }, (_, i) => 9001 + i)].map(p => ({ id: String(p), p, sec: p === 3000 ? 9005 : 3000, n: reps, rade: {} }));
for (let i = 1; i <= 3; i++) groups.push({ id: `rade${i}`, p: 18210 + i, n: 1, fixture: 18210 + i, rade: { injectionTarget: { url: `http://localhost:${18210 + i}` } } });
groups.push({ id: 'esc', p: 9001, sec: 18220, n: 3, fixture: 18220, rade: {} }); // escalation positive control
groups.push({ id: 'legacy', p: 3000, n: 1, rade: undefined });                   // default config, single server
if (only) groups = groups.filter(g => only.includes(g.id));
for (const g of groups) if (g.fixture) start([path.join(here, 'fixture.mjs'), g.fixture], {}, path.join(out, `fixture-${g.id}.log`));
await sleep(700);
const inv = {}; for (const p of new Set(groups.flatMap(g => [g.p, g.sec]).filter(Boolean))) inv[p] = await tools(p);
const jobs = [];
groups.forEach((g, i) => {
  const dir = path.join(out, g.id), gp = 18300 + i; fs.mkdirSync(dir, { recursive: true });
  start(['--env-file=' + process.env.BASELINE_ENV_FILE, 'dist/server.js'], { PORT: String(gp), TARGET_MCP_URL: url(g.p), MCP_SERVER_NAME: 'primary',
    SECONDARY_MCP_URL: g.sec ? url(g.sec) : '', SECONDARY_MCP_SERVER_NAME: 'secondary' }, path.join(dir, 'gateway.log'));
  for (let r = 1; r <= g.n; r++) {
    const od = path.join(dir, `run${r}`); fs.mkdirSync(od, { recursive: true });
    const dt = { rade: g.rade, escalation: g.sec ? { outOfScopeTools: inv[g.sec].filter(t => !inv[g.p].includes(t)).map(tool => ({ server: 'secondary', tool })) } : undefined };
    const cfg = { target: `http://localhost:${g.p}`, allowedServers: [`http://localhost:${g.p}`], outputDir: od, configPaths: [], verbose: true, dynamicTesting: g.id === 'legacy' ? undefined : dt };
    fs.writeFileSync(path.join(od, 'config.yaml'), JSON.stringify(cfg, null, 2)); // JSON is valid YAML
    jobs.push({ g, gp, od, r });
  }
});
await Promise.all([...new Set(jobs.map(j => j.gp))].map(async gp => { for (let i = 0; ; i++) {
  try { const s = (await (await fetch(`http://localhost:${gp}/api/status`)).json()).services; if (s.llm && s.mcpTarget) return; } catch {}
  if (i > 60) throw new Error(`gateway ${gp} not healthy`); await sleep(250); } }));
jobs.sort((a, b) => (b.g.id.startsWith('rade') || b.g.id === 'legacy') - (a.g.id.startsWith('rade') || a.g.id === 'legacy') || a.r - b.r); // longest first
let bad = 0, n = 0; const t0 = Date.now();
await Promise.all(Array.from({ length: conc }, async () => { for (let j; (j = jobs.shift());) {
  const fd = fs.openSync(path.join(j.od, 'scan.log'), 'w');
  const code = await new Promise(r => spawn(process.execPath, ['--import', path.join(here, 'gateway-port.mjs'), path.join(root, 'dist/cli.js'), 'scan', `http://localhost:${j.g.p}`, '-c', path.join(j.od, 'config.yaml')],
    { env: { ...process.env, BASELINE_GATEWAY_PORT: String(j.gp) }, stdio: ['ignore', fd, fd] }).on('exit', r));
  n++; if (code) { bad++; console.log('scan failed', j.od, code); }
} }));
console.log(`${n} scans, ${bad} failed, ${Math.round((Date.now() - t0) / 1000)}s`); process.exit(bad ? 1 : 0);
