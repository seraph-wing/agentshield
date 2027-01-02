// AgentShield hardcodes the gateway at localhost:8005. Redirect it per process so
// scans of different targets can run side by side. No AgentShield source is changed.
const real = globalThis.fetch, port = process.env.BASELINE_GATEWAY_PORT;
globalThis.fetch = (u, o) => real(typeof u === 'string' ? u.replace('http://localhost:8005/api/', `http://localhost:${port}/api/`) : u, o);
