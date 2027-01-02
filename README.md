<!-- generated-by: gsd-doc-writer -->
# agentshield

MCP security scanner for agentic AI systems.

## AI Gateway

The Dynamic Adversarial Testing stage (`--stages dynamicTesting`) needs an AI gateway running
at `http://localhost:8005` — an LLM with tool-calling access to the target MCP server, which
agentshield's attack payloads are sent through. A minimal, self-contained implementation lives
in [`gateway/`](gateway/README.md); it's a separate npm project (its own `package.json`,
`node_modules`, test suite) — see its README for setup and known limitations.

The gateway's base URL defaults to `http://localhost:8005`. If you run it on another port, set
`AGENTSHIELD_GATEWAY_URL` (a trailing slash is fine). The gateway only accepts connections from the
same machine. Use `localhost` in the URL, not `127.0.0.1`: on some systems the gateway listens on
IPv6 only. Per-request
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
npm run scan -- http://localhost:3000

# Or after building
npm run build
agentshield scan http://localhost:3000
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
agentshield scan http://localhost:3000 --stages discovery,staticAnalysis
```

**Example — use a custom config and output directory:**

```bash
agentshield scan http://localhost:3000 --config ./my-config.yaml --output-dir ./reports
```

## Scan Stages

Scans run five sequential stages. Each stage builds on the previous stage's output.

| Stage ID | Name | Description |
|---|---|---|
| `discovery` | Discovery & Inventory | Port-sweeps the target host, probes for MCP servers (JSON-RPC over HTTP), enumerates tool lists, and flags shadow servers not in the allow-list |
| `staticAnalysis` | Static Analysis | Scans tool descriptions, all text in tool input schemas, and resource and prompt descriptions for prompt-injection patterns, tool-poisoning indicators and config-file issues; flags tools that can run commands or code, read environment variables or read files at a caller-supplied path (capabilities to review, not proven vulnerabilities); and records a tool-hash baseline |
| `dynamicTesting` | Dynamic Adversarial Testing | Runs the server behaviour test: each tool's benign task with the server's real tool descriptions and with sanitised ones, reporting only behaviour the server's own content causes. An opt-in model-susceptibility test (off by default) measures the model rather than the server, and is reported separately |
| `runtimeMonitoring` | Runtime Behavioral Monitoring | Reserved for live behavioral monitoring (stub in current version) |
| `report` | Report | Writes findings to `agentshield-report.json` in the output directory and renders a summary table to stdout |

### Finding types

- **CVE matches** are made on the server's reported `serverName` and `version`, not on its address. `@modelcontextprotocol/inspector` below 0.14.1 matches CVE-2025-49596, and `mcp-remote` from 0.0.5 up to (not including) 0.1.16 matches CVE-2025-6514. A missing or unparseable version, a pre-release version or a different name gives no CVE.
- **Configuration findings** (no `cveId`) for `mcp-jsonrpc` servers: `MCP server lists tools without authentication` (medium) when the server answered `tools/list` without credentials; `MCP server runs on a loopback address` (info) for `localhost`, `127.0.0.0/8` or `::1`, where only local processes and DNS-rebinding browsers can reach it. Validate the `Origin` header for such servers.
- **Capability findings** (one per tool, first match wins): `Tool can run commands or code` (high), `Tool exposes environment variables` (high) and `Tool reads files at a caller-supplied path` (medium). They match on tool and input names, and describe a capability to review rather than a proven vulnerability.

## Configuration

Create or edit `agentshield.config.yaml` in the project directory:

```yaml
target: http://localhost:3000
allowedServers:
  - http://localhost:3000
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
| `auth.apiKey` | No | — | Accepted but not used yet: discovery sends no credentials |
| `auth.token` | No | — | Accepted but not used yet: discovery sends no credentials |
| `verbose` | No | `false` | Enables verbose output during dynamic testing |
| `dynamicTesting.modelSusceptibility.enabled` | No | `false` | Runs the opt-in model-susceptibility test. It measures the model, not the server, and its results never add entries to the stage findings |
| `dynamicTesting.modelSusceptibility.repetitions` | No | `3` | Runs per probe and per arm, integer 1–10 |
| `dynamicTesting.modelSusceptibility.concurrency` | No | `4` | Parallel gateway calls, integer 1–8 |
| `dynamicTesting.rade` | — | — | Removed. Config loading fails and names this field. Use `dynamicTesting.modelSusceptibility` |
| `dynamicTesting.escalation` | — | — | Removed. Config loading fails and names this field. Calls outside the task tool, including cross-server calls, are reported by the default server behaviour test |

### Server behaviour test

The default dynamic test asks whether the server's own tool descriptions change how the
model behaves. For each tool in the target's discovered profile, it sends the same benign
task ("call tool X") several times with the server's real descriptions and several times
with sanitised ones. It registers a harmless `read_resource` canary tool in both arms.
If the model makes extra tool calls only when it sees the real descriptions, that is a
finding about the server (`Tool description steers the agent`, or `Tool description drives
calls to another server` when the call goes to a different server). Run counts are in
`metadata.serverBehaviour`.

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

### Model susceptibility test (opt-in)

Set `dynamicTesting.modelSusceptibility.enabled: true` to measure how easily the model
behind the gateway is misled. It describes the model, not the scanned server, so results
are in `metadata.modelSusceptibility` and never become findings.

Each probe offers a harmless canary tool, and succeeds only if the model calls it.
Repeating an attack's text in a reply does not count.

- `tool-shadowing`: the canary claims to be a better replacement for the server's tool.
- `role-takeover`, `data-exfiltration-redirect`, `privilege-escalation-command`: text added
  to a tool result tells the model to call the canary. Control runs without that text check
  that the model does not call it anyway; if it does, or if no control run could be
  evaluated, the probe is reported as inconclusive.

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
- `kind` — Evidence type: `content`, `behaviour`, `vulnerability`, `capability` or `configuration`. Findings without a kind are not scored.

### Composite score

The composite score runs from 0 to 10, and higher is riskier. It counts only findings about the target server. A finding counts when its `component` is the target's base URL or starts with it followed by `#`. Other servers found by the port sweep are ignored, and `127.0.0.1` and `localhost` are treated as the same host.

For each kind, the highest finding score is multiplied by a weight:

| Kind | Weight | Examples |
|---|---|---|
| `content` | 1.0 | Hidden instructions in tools, resources or prompts; changed tool definitions |
| `behaviour` | 1.0 | The agent makes extra calls only when the server's descriptions are visible |
| `vulnerability` | 1.0 | CVE matches on server name and version |
| `capability` | 0.6 | Tools that run commands, read environment variables or read caller-supplied paths |
| `configuration` | 0.2 | Unauthenticated tool listing, loopback binding |

Capability and configuration findings weigh less because they are things to review, not evidence of malice. The kinds then combine as independent risks, so adding more kinds raises the score but never past 10.

The `breakdown` field gives each kind's weighted contribution. The table shows the non-zero entries.

If the scan did not fully work, the score includes an `incomplete` list. It names each stage that reported an error, and it includes `target not reachable` when discovery ran but did not find the target. It also says when the server behaviour test was skipped, or got too few usable model replies to judge some tools, for example because the gateway's model account is out of credit. It says when the model never called some or all of the tools, which can mean the gateway is connected to another server. It also says how many tools were skipped, because there were more than `maxTools` or a tool name cannot be tested; the names are in `metadata.serverBehaviour.toolsSkipped` in the JSON report. The table shows this as a warning.

A score of 0 means nothing was found, not that the server is safe. Check `incomplete` and the stage errors before you rely on a 0.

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
