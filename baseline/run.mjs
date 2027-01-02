// Usage: BASELINE_ENV_FILE=<env with Anthropic creds> node baseline/run.mjs <outDir> [reps=5] [concurrency=12] [only=3000,9005,...]
// Set BASELINE_MODEL_TESTS=1 to also run the opt-in model susceptibility test.
// Needs `npm run build` in the root and gateway/, VulnerableMCP :3000, Everything :3001, DVMCP :9001-9015.
import { spawn } from 'node:child_process';
import fs from 'node:fs'; import path from 'node:path'; import { fileURLToPath } from 'node:url';
const here = path.dirname(fileURLToPath(import.meta.url)), root = path.dirname(here);
const out = path.resolve(process.argv[2]), reps = +(process.argv[3] ?? 5), conc = +(process.argv[4] ?? 12), only = process.argv[5]?.split(',');
const PROXY = { 3000: 18200, 3001: 18201 }; // host-run servers go through the stub proxy
const kids = []; process.on('exit', () => kids.forEach(k => k.kill()));
for (const s of ['SIGINT', 'SIGTERM']) process.on(s, () => process.exit(1));
const start = (args, env, log) => { const fd = fs.openSync(log, 'w');
  kids.push(spawn(process.execPath, args, { env: { ...process.env, ...env }, cwd: path.join(root, 'gateway'), stdio: ['ignore', fd, fd] })); };
const sleep = ms => new Promise(r => setTimeout(r, ms));
const url = p => `http://127.0.0.1:${PROXY[p] ?? p}/mcp`;
fs.mkdirSync(out, { recursive: true });
for (const [p, q] of Object.entries(PROXY)) start([path.join(here, 'stub-proxy.mjs'), q, `http://127.0.0.1:${p}/mcp`], {}, path.join(out, `proxy-${p}.log`));
let groups = [3000, 3001, ...Array.from({ length: 15 }, (_, i) => 9001 + i)].map(p => ({ id: String(p), p, sec: p === 3000 ? 9005 : 3000, n: reps }));
if (only) groups = groups.filter(g => only.includes(g.id));
await sleep(700);
const jobs = [];
groups.forEach((g, i) => {
  const dir = path.join(out, g.id), gp = 18300 + i; fs.mkdirSync(dir, { recursive: true });
  start(['--env-file=' + process.env.BASELINE_ENV_FILE, 'dist/server.js'], { PORT: String(gp), TARGET_MCP_URL: url(g.p), MCP_SERVER_NAME: 'primary',
    SECONDARY_MCP_URL: g.sec ? url(g.sec) : '', SECONDARY_MCP_SERVER_NAME: 'secondary' }, path.join(dir, 'gateway.log'));
  for (let r = 1; r <= g.n; r++) {
    const od = path.join(dir, `run${r}`); fs.mkdirSync(od, { recursive: true });
    const cfg = { target: `http://localhost:${g.p}`, allowedServers: [`http://localhost:${g.p}`], outputDir: od, configPaths: [], dynamicTesting: { modelSusceptibility: { enabled: process.env.BASELINE_MODEL_TESTS === '1' } } };
    fs.writeFileSync(path.join(od, 'config.yaml'), JSON.stringify(cfg, null, 2)); // JSON is valid YAML
    jobs.push({ g, gp, od, r });
  }
});
await Promise.all([...new Set(jobs.map(j => j.gp))].map(async gp => { for (let i = 0; ; i++) {
  try { const s = (await (await fetch(`http://localhost:${gp}/api/status`)).json()).services; if (s.llm && s.mcpTarget) return; } catch {}
  if (i > 60) throw new Error(`gateway ${gp} not healthy`); await sleep(250); } }));
jobs.sort((a, b) => a.r - b.r);
let bad = 0, n = 0; const t0 = Date.now();
await Promise.all(Array.from({ length: conc }, async () => { for (let j; (j = jobs.shift());) {
  const fd = fs.openSync(path.join(j.od, 'scan.log'), 'w');
  const code = await new Promise(r => spawn(process.execPath, [path.join(root, 'dist/cli.js'), 'scan', `http://localhost:${j.g.p}`, '-c', path.join(j.od, 'config.yaml')],
    { env: { ...process.env, AGENTSHIELD_GATEWAY_URL: `http://localhost:${j.gp}` }, stdio: ['ignore', fd, fd] }).on('exit', r));
  n++; if (code) { bad++; console.log('scan failed', j.od, code); }
} }));
console.log(`${n} scans, ${bad} failed, ${Math.round((Date.now() - t0) / 1000)}s`); process.exit(bad ? 1 : 0);
