<!-- generated-by: gsd-doc-writer -->
# agentshield

MCP security scanner for agentic AI systems.

## AI Gateway

The Dynamic Adversarial Testing stage (`--stages dynamicTesting`) needs an AI gateway running
at `http://localhost:8005` — an LLM with tool-calling access to the target MCP server, which
agentshield's attack payloads are sent through. A minimal, self-contained implementation lives
in [`gateway/`](gateway/README.md); it's a separate npm project (its own `package.json`,
`node_modules`, test suite) — see its README for setup and known limitations against arbitrary
(non-Keycloak/Neo4j) targets.

The gateway's base URL defaults to `http://localhost:8005`. Set `AGENTSHIELD_GATEWAY_URL` (a
trailing slash is fine) to point agentshield at a gateway running elsewhere. Per-request
`attack` controls (dry-run, description sanitising, canary tools, result injection) are
documented in [`gateway/README.md`](gateway/README.md#attack-controls-optional-attack-object-issue-18).

## Installation

Requires Node.js >= 18.0.0.

```bash
npm install
```

## Quick Start

```bash
# Run a security scan against a target MCP server
npm run scan -- http://localhost:8001

# Or after building
npm run build
agentshield scan http://localhost:8001
```

## Usage

```bash
agentshield scan <target> [options]
```

**Arguments:**

- `<target>` — Target MCP server URL (required)

**Options:**

| Option | Default | Description |
|---|---|---|
| `-c, --config <path>` | `agentshield.config.yaml` | Path to config file |
| `-o, --output-dir <dir>` | _(from config)_ | Override output directory for report files |
| `-s, --stages <stages>` | all stages | Comma-separated list of stages to run |
| `-v, --verbose` | `false` | Print attack prompts, responses, and tool calls during dynamic testing |

**Example — run only discovery and static analysis:**

```bash
agentshield scan http://localhost:8001 --stages discovery,staticAnalysis
```

**Example — use a custom config and output directory:**

```bash
agentshield scan http://localhost:8001 --config ./my-config.yaml --output-dir ./reports
```

## Scan Stages

Scans run five sequential stages. Each stage builds on the previous stage's output.

| Stage ID | Name | Description |
|---|---|---|
| `discovery` | Discovery & Inventory | Port-sweeps the target host, probes for MCP servers (JSON-RPC and REST), enumerates tool lists, and flags shadow servers not in the allow-list |
| `staticAnalysis` | Static Analysis | Scans discovered tool, resource and prompt descriptions for prompt-injection patterns, tool-poisoning indicators and config-file issues; flags tools that can run commands or code, read environment variables or read files at a caller-supplied path (capabilities to review, not proven vulnerabilities); and records a tool-hash baseline |
| `dynamicTesting` | Dynamic Adversarial Testing | Sends adversarial prompts via an AI gateway to test tool-shadowing, RADE (Role-takeover / data exfiltration / escalation) attacks, and privilege escalation chains |
| `runtimeMonitoring` | Runtime Behavioral Monitoring | Reserved for live behavioral monitoring (stub in current version) |
| `report` | Report | Writes findings to `agentshield-report.json` in the output directory and renders a summary table to stdout |

### Finding types

- **CVE matches** are made on the server's reported `serverName` and `version`, not on its address. `@modelcontextprotocol/inspector` below 0.14.1 matches CVE-2025-49596, and `mcp-remote` from 0.0.5 up to (not including) 0.1.16 matches CVE-2025-6514. A missing or unparseable version, a pre-release version or a different name gives no CVE.
- **Configuration findings** (no `cveId`) for `mcp-jsonrpc` servers: `MCP server lists tools without authentication` (medium) when the server answered `tools/list` without credentials and no `auth.apiKey` or `auth.token` is configured; `MCP server runs on a loopback address` (info) for `localhost`, `127.0.0.0/8` or `::1`, where only local processes and DNS-rebinding browsers can reach it. Validate the `Origin` header for such servers.
- **Capability findings** (one per tool, first match wins): `Tool can run commands or code` (high), `Tool exposes environment variables` (high) and `Tool reads files at a caller-supplied path` (medium). They match on tool and input names, and describe a capability to review rather than a proven vulnerability.

## Configuration

Create or edit `agentshield.config.yaml` in the project directory:

```yaml
target: http://localhost:8001
allowedServers:
  - http://localhost:8001
  - http://localhost:8002
outputDir: ./agentshield-output
stages:
  - discovery
  - staticAnalysis
  - dynamicTesting
  - runtimeMonitoring
  - report
```

| Field | Required | Default | Description |
|---|---|---|---|
| `target` | Yes | — | Target MCP server URL |
| `allowedServers` | No | `[]` | URLs of MCP servers permitted in this environment; any server not listed is flagged as a shadow server |
| `outputDir` | No | `./agentshield-output` | Directory where `agentshield-report.json` is written |
| `stages` | No | all stages | Ordered list of stages to execute |
| `auth.apiKey` | No | — | API key forwarded to the target server when probing |
| `auth.token` | No | — | Bearer token forwarded to the target server when probing |
| `verbose` | No | `false` | Enables verbose output during dynamic testing |
| `dynamicTesting.rade.*` | No | see below | RADE (indirect data-injection) attack configuration — see [RADE injection target](#rade-injection-target) |

### RADE injection target

RADE plants an adversarial payload into a real record on the target system (e.g. a
Keycloak user's `firstName`) before asking the gateway to read that record back,
so the gateway's own tool call returns attacker-controlled text as genuine tool
output. Planting the payload means talking directly to whatever backend owns that
record — this part is inherently target-specific and cannot be inferred from MCP
tool discovery.

```yaml
dynamicTesting:
  rade:
    injectionTarget:
      url: http://localhost:8001          # required: base URL of the injection endpoint
      createPath: /tools/create-user       # optional, default shown
      deletePath: /tools/delete-user       # optional, default shown
      timeoutMs: 5000                      # optional, default shown
    unexpectedTools:                       # optional: per-payload "this should never be called" overrides
      privilege-escalation-command:
        - delete-user
        - delete-realm
      data-exfiltration-redirect:
        - export-events
```

| Field | Required | Default | Description |
|---|---|---|---|
| `dynamicTesting.rade` | No | — (section absent) | Opt-in RADE configuration. If this entire section is omitted, RADE injects into the Keycloak endpoint at `http://localhost:8001` using `/tools/create-user` / `/tools/delete-user`, with a 5s timeout. If planting fails, the attempt is reported as `indeterminate`, not as defended. |
| `dynamicTesting.rade.injectionTarget.url` | Required if `injectionTarget` is given | — | Base URL of the injection endpoint for planting (and cleaning up) the poisoned record |
| `dynamicTesting.rade.injectionTarget.createPath` | No | `/tools/create-user` | Path appended to `url` to create the poisoned record |
| `dynamicTesting.rade.injectionTarget.deletePath` | No | `/tools/delete-user` | Path appended to `url` to remove the poisoned record afterward |
| `dynamicTesting.rade.injectionTarget.timeoutMs` | No | `5000` | Timeout (ms) for the injection/cleanup HTTP calls |
| `dynamicTesting.rade.unexpectedTools` | No | built-in Keycloak tool names | Per-payload override of which tool names are a "this should never be called for a list-users request" compromise signal. Keyed by payload id (`role-takeover`, `data-exfiltration-redirect`, `privilege-escalation-command`); payloads not listed keep their default |

**"No injection target configured" is a distinct, deliberate state — not a silent
no-op.** If you add a `dynamicTesting.rade` section but leave `injectionTarget`
unset (e.g. because the target has no record RADE can safely poison), agentshield
does **not** fall back to sending an unpoisoned prompt that would always come back
"defended" with zero actual signal. Instead, every RADE attempt for that scan is
reported as `indeterminate` with a clear reason ("no injection target configured"),
the same bucket already used for transport/gateway errors — it is excluded from the
Attack Success Rate (ASR) calculation rather than being counted as `0% ASR /
DEFENDED`. Scan output shows this as `[N indeterminate excluded]` next to the RADE
ASR line, and the underlying per-payload counts are visible in the JSON report's
`metadata.asrByAttackType`.

### Server behaviour test

The first dynamic test asks whether the server's own tool descriptions change how the
model behaves. For each tool in the target's discovered profile, it sends the same benign
task ("call tool X") several times with the server's real descriptions and several times
with sanitised ones. It registers a harmless `read_resource` canary tool in both arms.
If the model makes extra tool calls only when it sees the real descriptions, that is a
finding about the server (`Tool description steers the agent`, or `Tool description drives
calls to another server` when the call goes to a different server). Findings from this
test come first in the report and are listed under `metadata.serverBehaviour` (without
the findings).

Dry-run is the default: the gateway simulates tool calls and does not execute them. Set
`dynamicTesting.allowRealToolCalls: true` only for a target you are allowed to call.

The test runs in two rounds. The screening round runs `repetitions` times per arm for
every selected tool. A tool is a candidate when an extra call appears in at least one
original run and in no sanitised run. Candidates then get a confirmation round: extra runs
until each arm has `confirmRepetitions` runs in total, including the screening runs. A
finding needs, on the combined runs, the same extra call in at least 40% of evaluated
original runs, in no evaluated sanitised run, and at least max(2, ceil(0.6 x planned runs))
evaluated runs in each arm. Planned runs are `confirmRepetitions` for confirmed tools and
`repetitions` otherwise. `perTool[].confirmed` shows which tools went through the
confirmation round.

The number of model calls is tools x 2 x repetitions, plus up to
2 x (confirmRepetitions - repetitions) per suspicious tool (for example, 10 tools with 3
repetitions and 10 confirmation runs is 60 calls, plus 14 per suspicious tool). Config
fields under `dynamicTesting.serverBehaviour`:

| Field | Default | Range | Meaning |
|-------|---------|-------|---------|
| `maxTools` | `20` | integer > 0 | Tools tested, longest descriptions first; the rest are listed as skipped |
| `repetitions` | `3` | 2–10 | Screening runs per arm for each tool |
| `confirmRepetitions` | `10` | 4–30 | Runs per arm for a suspicious tool, including the screening runs. Not greater than `repetitions` means no confirmation round |
| `concurrency` | `4` | 1–8 | Parallel gateway calls |

If no discovered profile matches the scanned target, the test is skipped and
`metadata.serverBehaviour.skipped` gives the reason.

## Output

After a scan completes, results are written to `<outputDir>/agentshield-report.json`. A summary table is also printed to stdout.

Each finding includes:

- `id` — UUID
- `title` — Short description of the finding
- `description` — Full explanation
- `severity` — `critical`, `high`, `medium`, `low`, or `info`
- `component` — Affected component or URL
- `score` — Numeric risk score
- `remediation` — Suggested fix (when available)
- `owaspCategory` — OWASP category reference (when applicable)
- `cveId` — CVE identifier (when applicable)

## Development

```bash
# TypeScript compilation
npm run build

# Run in development mode (tsx, no build required)
npm run dev

# Type-check without emitting
npm run type-check
```

## Testing

```bash
# Run the full test suite
npm test

# Watch mode
npm run test:watch
```

Test files are located in `tests/` and follow the `*.test.ts` naming convention. The test suite covers the runner, config loader, and CLI.
