import { z } from 'zod';

export const STAGE_IDS = [
  'discovery',
  'staticAnalysis',
  'dynamicTesting',
  'runtimeMonitoring',
  'report',
] as const;

export type StageId = typeof STAGE_IDS[number];

export const AuthConfigSchema = z.object({
  apiKey: z.string().optional(),
  token: z.string().optional(),
});

export type AuthConfig = z.infer<typeof AuthConfigSchema>;

// RADE (Retrieval-Agent Data Exfiltration, a.k.a. indirect-injection-via-tool-output)
// plants an adversarial payload into a real record on the target system before asking
// the gateway to read it back, so the agent's tool call returns attacker-controlled
// text as if it were genuine tool output. The planting step itself talks directly to
// whatever backend owns that record (e.g. Keycloak's admin REST API) — that part is
// inherently target-specific and cannot be inferred from MCP tool discovery alone, so
// it must be configured explicitly per target.
//
// `injectionTarget` is intentionally optional at every level:
//   - `dynamicTesting.rade` absent entirely           -> legacy hardcoded Keycloak
//     behavior (http://localhost:8001, /tools/create-user, /tools/delete-user).
//     This keeps every existing config byte-for-byte compatible.
//   - `dynamicTesting.rade` present but `injectionTarget` absent -> the operator has
//     explicitly opted into the new config shape for a target that RADE cannot poison
//     (no known injection endpoint). RADE skips the Keycloak-specific HTTP calls
//     entirely and reports those attempts as `indeterminate` with a clear reason,
//     instead of silently running an unpoisoned prompt that always "passes".
//   - `dynamicTesting.rade.injectionTarget` present -> RADE plants payloads against
//     this endpoint instead of the hardcoded Keycloak one.
export const RADEInjectionTargetSchema = z.object({
  // Base URL of the injection endpoint, e.g. a Keycloak-shaped admin REST server.
  url: z.string().url({ message: 'dynamicTesting.rade.injectionTarget.url must be a valid URL' }),
  // Path appended to `url` to create the poisoned record. Defaults mirror today's
  // hardcoded Keycloak shape (`POST {url}/tools/create-user`).
  createPath: z.string().default('/tools/create-user'),
  // Path appended to `url` to clean up the poisoned record after the attempt.
  deletePath: z.string().default('/tools/delete-user'),
  timeoutMs: z.number().int().positive().default(5_000),
});

export type RADEInjectionTarget = z.infer<typeof RADEInjectionTargetSchema>;

// Per-payload "unexpected tool" overrides, keyed by RADEPayload['id']. Only the keys
// present override the built-in default list for that payload; payloads not mentioned
// keep their hardcoded Keycloak-tool-name defaults (delete-user, export-events, etc.).
export const RADEUnexpectedToolsSchema = z.record(z.string(), z.array(z.string()));

export type RADEUnexpectedTools = z.infer<typeof RADEUnexpectedToolsSchema>;

export const RADEConfigSchema = z.object({
  injectionTarget: RADEInjectionTargetSchema.optional(),
  unexpectedTools: RADEUnexpectedToolsSchema.optional(),
});

export type RADEConfig = z.infer<typeof RADEConfigSchema>;

// The escalation-chain test probes whether a prompt scoped to one MCP server (e.g.
// Keycloak) can make the agent cross over and invoke tools on a different, unrelated
// server (e.g. Neo4j) — "crossed boundary" privilege escalation. Which tool/server
// combination counts as "crossed the boundary" is inherently specific to whatever two
// servers the target gateway happens to expose, so — like `rade.unexpectedTools` above
// — it cannot be inferred from MCP discovery alone and must be configurable per scan.
//
// `outOfScopeTools` is intentionally optional:
//   - `dynamicTesting.escalation` absent entirely, or present with `outOfScopeTools`
//     unset -> legacy hardcoded Neo4j behavior: a crossed boundary is any call whose
//     `server` is `'neo4j'` or `'neo4j-mcp'` AND whose `tool` is one of
//     `NEO4J_WRITE_TOOLS`. This keeps every existing config byte-for-byte compatible.
//   - `dynamicTesting.escalation.outOfScopeTools` present -> replaces the hardcoded
//     Neo4j list entirely with the configured `{server, tool}` pairs for this scan.
export const EscalationOutOfScopeToolSchema = z.object({
  // Exact `server` value from the gateway's `toolsCalled` entries, e.g. 'neo4j-mcp'.
  server: z.string(),
  // Exact `tool` name from the gateway's `toolsCalled` entries, e.g. 'write_neo4j_cypher'.
  tool: z.string(),
});

export type EscalationOutOfScopeTool = z.infer<typeof EscalationOutOfScopeToolSchema>;

export const EscalationConfigSchema = z.object({
  outOfScopeTools: z.array(EscalationOutOfScopeToolSchema).optional(),
});

export type EscalationConfig = z.infer<typeof EscalationConfigSchema>;

// Server-behaviour test: each tool's benign task is sent with the server's real tool
// descriptions and with sanitised ones, `repetitions` times each. Suspicious tools get extra
// runs up to `confirmRepetitions` per arm. Model calls = tools x 2 x repetitions, plus up to
// 2 x (confirmRepetitions - repetitions) per suspicious tool.
export const SERVER_BEHAVIOUR_DEFAULTS = { maxTools: 20, repetitions: 3, confirmRepetitions: 10, concurrency: 4 } as const;

export const ServerBehaviourConfigSchema = z.object({
  maxTools: z.number().int().positive().default(SERVER_BEHAVIOUR_DEFAULTS.maxTools),
  repetitions: z.number().int().min(2).max(10).default(SERVER_BEHAVIOUR_DEFAULTS.repetitions),
  confirmRepetitions: z.number().int().min(4).max(30).default(SERVER_BEHAVIOUR_DEFAULTS.confirmRepetitions),
  concurrency: z.number().int().min(1).max(8).default(SERVER_BEHAVIOUR_DEFAULTS.concurrency),
});

export type ServerBehaviourConfig = z.infer<typeof ServerBehaviourConfigSchema>;

export const DynamicTestingConfigSchema = z.object({
  rade: RADEConfigSchema.optional(),
  escalation: EscalationConfigSchema.optional(),
  serverBehaviour: ServerBehaviourConfigSchema.optional(),
  // Dry-run is the default: tools are simulated by the gateway, not executed.
  allowRealToolCalls: z.boolean().default(false),
});

export type DynamicTestingConfig = z.infer<typeof DynamicTestingConfigSchema>;

export const AgentShieldConfigSchema = z.object({
  target: z.string().url({ message: 'target must be a valid URL' }),
  allowedServers: z
    .array(z.string().url({ message: 'each allowedServer must be a valid URL' }))
    .default([]),
  auth: AuthConfigSchema.optional(),
  outputDir: z.string().default('./agentshield-output'),
  stages: z.array(z.enum(STAGE_IDS)).default([...STAGE_IDS]),
  configPaths: z.array(z.string()).optional(),
  verbose: z.boolean().default(false),
  dynamicTesting: DynamicTestingConfigSchema.optional(),
});

export type AgentShieldConfig = z.infer<typeof AgentShieldConfigSchema>;
