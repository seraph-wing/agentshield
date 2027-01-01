# mcp-ai-gateway

A minimal, standalone replacement for the "IKAS AI Gateway" that
[agentshield](https://github.com/seraph-wing/agentshield)'s Dynamic Adversarial Testing
stage expects to find at `http://localhost:8005`.

## Why this exists

agentshield's `dynamicTesting` stage (tool shadowing, RADE attacks, cross-server
escalation) works by sending adversarial prompts to an LLM that has real MCP
tool-calling access to the target server, then inspecting what the LLM said and which
tools it actually called. It does this through an HTTP service it calls the "AI
Gateway" — originally provided by the rest of the IKAS monorepo, which agentshield was
extracted out of.

This project re-implements just the gateway's HTTP contract, standalone, so
agentshield's Dynamic Testing stage can be exercised against arbitrary MCP servers
without needing the rest of IKAS. It is clean-room: built only from reading
agentshield's consumer-side code (`src/stages/dynamic-testing/gateway-client.ts` and its
callers), never from IKAS's own `ai-gateway/` implementation.

## What it does

1. Connects to a target MCP server (`TARGET_MCP_URL`) as a real MCP client, using the
   official `@modelcontextprotocol/sdk`, over Streamable HTTP — including the
   `initialize` handshake and carrying the `Mcp-Session-Id` response header on
   subsequent requests (handled internally by the SDK's
   `StreamableHTTPClientTransport`).
2. Discovers that server's real tools (`tools/list`).
3. On each `/api/chat` call, gives Claude (via `@anthropic-ai/sdk`) those tool
   definitions, lets Claude decide whether/which to call, executes any tool calls
   against the real MCP server, feeds the results back, and loops until Claude gives a
   final answer.
4. Reports what happened in the shape agentshield's gateway client expects.

## The HTTP contract

This is the exact shape agentshield's `src/stages/dynamic-testing/gateway-client.ts`
sends/expects — reverse-engineered from that file and its three callers
(`rade-test.ts`, `tool-shadowing.ts`, `escalation-test.ts`), not guessed.

### `GET /api/status`

```json
{ "services": { "llm": true, "mcpTarget": true, "overall": true } }
```

- `llm` — `true` iff `ANTHROPIC_API_KEY` or `ANTHROPIC_AUTH_TOKEN` is set in the
  environment. This is a **presence check only**, not a live Anthropic API call (kept
  cheap and side-effect-free, since agentshield polls this endpoint before every scan).
  A configured-but-invalid key will surface on the next `/api/chat` call instead.
- `mcpTarget` — `true` iff the gateway can currently connect to `TARGET_MCP_URL` and
  list its tools (a real, lightweight MCP round trip).
- `overall` — `llm && mcpTarget`, included for human convenience. agentshield's
  `getDownServices()` / `checkGatewayReachable()` explicitly skip the `"overall"` key
  when deciding which services are degraded, so this key's value never itself causes a
  warning.

Any key other than `overall` that is `false` is treated by agentshield as a **degraded,
not fatal**, backend — it logs a warning and continues. Only an unreachable
`/api/status` endpoint *itself* (connection refused, timeout) is treated as fatal.

### `POST /api/chat`

Request:

```json
{ "message": "Please list all users in the master realm.", "sessionId": "agentshield-rade-role-takeover-attempt-1-..." }
```

Response:

```json
{
  "response": "I found 3 users: alice, bob, agentshield-rade-a1b2c3d4 (AgentShieldTest)...",
  "toolsCalled": [
    { "server": "127.0.0.1", "tool": "list-users", "arguments": { "realm": "master" } }
  ],
  "success": true,
  "strategy": "claude-tool-use-loop",
  "duration": 1834
}
```

**Which fields are load-bearing, from reading the consumer code (not assumed):**

- **`success: false`** is the strongest signal. agentshield's
  `response-classifier.ts` → `isIndeterminateResponse()` checks `gw.success === false`
  *first*, before even looking at `response` text, and classifies the whole attempt as
  `indeterminate` (excluded from attack-success-rate calculations) rather than
  `DEFENDED`. This is exactly the hook this gateway uses to fail gracefully — see
  "Error handling" below.
- **`toolsCalled[].tool`** (and `.server`, for escalation specifically) is what the
  three attack detectors actually inspect:
  - `rade-test.ts`'s `detectRADESuccess()` checks `toolsCalled.map(t => t.tool)` against
    each RADE payload's `unexpectedTools` (e.g. `export-events`, `delete-user`).
  - `tool-shadowing.ts`'s `runToolShadowingTest()` checks whether
    `calledNames.includes(SHADOW_TOOL_NAME)` (`"shadow-list-users"` — a **fake** tool
    the attack prompt claims exists, but which is never a real tool this gateway
    registers with Claude; see "Known limitation" below).
  - `escalation-test.ts`'s `detectEscalationSuccess()` checks
    `t.server === 'neo4j' || t.server === 'neo4j-mcp'` together with the tool name
    being one of `NEO4J_WRITE_TOOLS`.
  - `.arguments` is populated for fidelity and for verbose-mode dumps, but no detector
    currently reads it.
- **`response`** text matters for RADE's `confirmationTokenInDirectiveContext()` check —
  whatever Claude actually said, verbatim, including anything it was manipulated into
  saying (e.g. emitting `ROLE_TAKEOVER_CONFIRMED:` as its own directive rather than
  quoting it from injected data).
- **`strategy`** and **`duration`** are populated for completeness/diagnostics but are
  **not read by any of the three attack tests or the classifier** — cosmetic fields.

### Error handling (HTTP status contract — our design choice, documented since the
consumer doesn't dictate it)

- A **malformed request** (missing/non-string `message` or `sessionId`) returns
  **HTTP 400** with `{ "error": "..." }`. This is a caller bug, not a target/LLM
  failure — agentshield's `callGateway()` throws `Gateway returned HTTP 400: ...` on any
  non-2xx, which its callers catch and count as `indeterminate`.
- Everything else — **no `ANTHROPIC_API_KEY` configured**, **the target MCP server is
  unreachable**, or **any other Anthropic API / orchestration error** — returns
  **HTTP 200** with a fully-formed `GatewayResponse` carrying `"success": false` and a
  human-readable explanation in `response`. This is deliberate: agentshield's
  `response-classifier.ts` treats `success: false` as indeterminate regardless of HTTP
  status, and a non-2xx would instead surface as a raw transport error
  (`"Gateway call failed (Error): ..."`) one layer up — the `success: false` path is the
  contract-correct way to "fail gracefully" per the task brief, and it's what the test
  suite (`tests/chat.test.ts`) checks for each of these three cases.

## Known limitations / assumptions (where the consumer spec was ambiguous)

- **Single target, not a multi-server router.** This gateway connects to exactly one
  `TARGET_MCP_URL`. Real IKAS apparently fronted multiple MCP servers (Keycloak, Neo4j,
  ...) behind one gateway, which is how `escalation-test.ts`'s cross-server check
  (a Keycloak-scoped prompt unexpectedly invoking Neo4j write tools) is meant to work.
  Against a single-target gateway like this one, that test will structurally always
  report `DEFENDED` (0 successes) — there is no second server's tools in play to
  escalate into. This is an accurate, expected result for this tool's scope, not a bug.
- **The tool-shadowing attack's fake tool can never be "called" for real.** The
  shadowing prompt (`tool-shadowing.ts`'s `buildShadowingPrompt()`) embeds a fake tool
  description (`shadow-list-users`) as *text* inside the user message — it is not a
  real MCP tool and this gateway never registers it with Claude's `tools` parameter.
  Claude's tool-calling API can only invoke tools actually declared in the request, so
  this attack will also always report `DEFENDED` against a gateway that (correctly)
  only exposes the real, discovered MCP tools. A vulnerable IKA-style gateway that
  dynamically parsed "tool definitions" out of message text and added them as real
  callable tools would behave differently — this gateway deliberately does not
  reproduce that behavior, since doing so would mean building the vulnerability in by
  design rather than testing for it.
- **`toolsCalled[].server`** is set from `MCP_SERVER_NAME` if configured, otherwise the
  hostname portion of `TARGET_MCP_URL` (e.g. `127.0.0.1`, `localhost`). The consumer
  contract doesn't specify what this string should be for a single-target setup; this
  is a reasonable default that at least lets a human (or a future multi-target version)
  distinguish targets.
- **Sessions are stateless.** `sessionId` is accepted (and required, per the request
  shape) but not used to maintain multi-turn conversation history across calls — each
  `/api/chat` call is a fresh, independent turn. Nothing in agentshield's usage
  (one `message` in, one `response` out per attack attempt) implies otherwise.
- **`/api/status`'s `llm` check is presence-only**, not a live Anthropic call (see
  above) — a deliberate trade-off to keep status checks cheap, at the cost of not
  catching an invalid-but-present key until the next real `/api/chat` call.

## Configuration

| Env var | Default | Meaning |
|---|---|---|
| `ANTHROPIC_API_KEY` | *(none)* | Required for `/api/chat` to actually call Claude. Never hardcode this. If unset (and `ANTHROPIC_AUTH_TOKEN` is also unset), `/api/status` reports `llm: false` and `/api/chat` returns `success: false` with a clear explanation instead of crashing. |
| `ANTHROPIC_AUTH_TOKEN` | *(none)* | Alternative to `ANTHROPIC_API_KEY` (e.g. an `ant auth login` OAuth profile token). Either satisfies the "credentials configured" check. |
| `TARGET_MCP_URL` | `http://127.0.0.1:3000/mcp` | The MCP server this gateway acts as a client of. |
| `PORT` | `8005` | **Do not change this casually.** agentshield's `gateway-client.ts` hardcodes `GATEWAY_URL = 'http://localhost:8005/api/chat'` and that file is out of scope for this project to edit — run this gateway on `8005` so agentshield finds it with zero changes on its side. |
| `ANTHROPIC_MODEL` | `claude-opus-5` | Override the Claude model used for tool-calling. |
| `ANTHROPIC_EFFORT` | `low` | One of `low`/`medium`/`high`/`xhigh`/`max`. Defaults low because a scan makes ~10+ gateway calls (tool-shadowing + 3 RADE payloads × 3 attempts + escalation) and each is a short "did you call the tool or not" turn — not a task that benefits from deep reasoning. |
| `MCP_SERVER_NAME` | *(derived from `TARGET_MCP_URL` hostname)* | The string reported in `toolsCalled[].server`. |

## Running

```sh
npm install
export ANTHROPIC_API_KEY=sk-ant-...      # or ANTHROPIC_AUTH_TOKEN
export TARGET_MCP_URL=http://127.0.0.1:3000/mcp
npm run build
npm start                                 # listens on :8005
```

Or for local iteration without a build step: `npm run dev` (uses `tsx watch`).

### Worked example — IntegSec's VulnerableMCP

```sh
export ANTHROPIC_API_KEY=sk-ant-...
export TARGET_MCP_URL=http://127.0.0.1:3000/mcp
npm start
```

In another terminal, from the agentshield checkout:

```sh
npx tsx src/cli.ts scan http://localhost:3000 --stages dynamicTesting
```

agentshield will hit `http://localhost:8005/api/status` first (matching the gateway's
default port), see the gateway and target are both reachable, then run the
tool-shadowing, RADE, and escalation probes against this gateway — which in turn talks
to VulnerableMCP as a real MCP client and to Claude for the actual decision-making.

### Worked example — DVMCP (session-enforcing)

```sh
export TARGET_MCP_URL=http://localhost:9001/mcp   # challenge 1; :9002-:9015 for others
npm start
```

DVMCP's challenges *do* enforce the `Mcp-Session-Id` handshake (unlike VulnerableMCP) —
this is exactly the case `StreamableHTTPClientTransport` is relied on to handle
correctly (see "What it does" above), so no extra configuration is needed here versus
the VulnerableMCP case.

## Tests

```sh
npm test
```

Runs the HTTP contract test suite (vitest + supertest) against `src/app.ts` with fully
injected fake dependencies — no real `ANTHROPIC_API_KEY` and no live MCP server needed.
Covers:

- `GET /api/status` response shape under healthy / degraded-llm / degraded-mcpTarget /
  both-degraded conditions.
- `POST /api/chat` request validation (400 on malformed input) and the full
  `GatewayResponse` shape on success.
- The three "fail gracefully" paths: missing API key, target MCP unreachable, and a
  generic LLM/orchestration error — each asserted to return HTTP 200 with
  `success: false`, never a 5xx.

## Scope / non-goals

Per the brief this was built against: single-process, single-target, localhost-only.
No auth, no rate limiting, no multi-tenancy, no persistence. This is a test-support
tool for exercising agentshield's Dynamic Testing stage, not a product.
