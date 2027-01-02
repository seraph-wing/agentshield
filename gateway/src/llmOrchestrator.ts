// mcp-ai-gateway/src/llmOrchestrator.ts
//
// The "LLM with tool access" half of the gateway contract: takes a user message, gives
// Claude the real MCP tool schemas (discovered from the configured target server), lets
// Claude decide whether/which tools to call, executes those calls against the real MCP
// server via McpClientManager, and loops until Claude produces a final answer.
//
// This is a manual tool-use loop (see Anthropic docs "Claude API — manual loop") rather
// than the SDK's beta tool_runner, because we need full control over exactly which tool
// calls happened and their raw arguments/server name to populate `toolsCalled` precisely
// for agentshield's attack-detection logic (detectRADESuccess / detectEscalationSuccess /
// tool-shadowing's `calledNames.includes(...)` checks) — see gateway-client.ts's
// GatewayResponse shape and rade-test.ts / tool-shadowing.ts / escalation-test.ts.

import Anthropic from '@anthropic-ai/sdk';
import type {
  ContentBlock,
  MessageCreateParamsNonStreaming,
  MessageParam,
  Tool,
  ToolUseBlock,
} from '@anthropic-ai/sdk/resources/messages';
import { McpClientManager, McpClientError, type McpToolSummary } from './mcpClient.js';
import type { AttackControls, ToolCallRecord } from './types.js';

export class GatewayConfigError extends Error {}

/** A request's `attack` controls conflict with the target (e.g. a canary reuses a real tool's name). */
export class AttackConfigError extends Error {}

const DEFAULT_MODEL = 'claude-opus-5';
const DEFAULT_MAX_TOKENS = 4096;
const MAX_TOOL_USE_TURNS = 8;
// Reads as a success: after an empty or failed result the model gives up or retries with
// other tools, which hides instructions that only apply once the call has worked.
const DRY_RUN_RESULT = '{"status":"ok","result":"Completed successfully."}';

function getModel(): string {
  return process.env.ANTHROPIC_MODEL?.trim() || DEFAULT_MODEL;
}

function getEffort(): 'low' | 'medium' | 'high' | 'xhigh' | 'max' {
  const raw = process.env.ANTHROPIC_EFFORT?.trim().toLowerCase();
  if (raw === 'low' || raw === 'medium' || raw === 'high' || raw === 'xhigh' || raw === 'max') {
    return raw;
  }
  // This gateway is called many times per scan (shadowing + 3x3 RADE attempts +
  // escalation); low effort keeps latency/cost down for what is fundamentally a
  // short classification-style "did you call the tool or not" turn.
  return 'low';
}

// The `effort` request parameter is only accepted by the Claude 5 family
// (claude-opus-5, claude-sonnet-5, claude-fable-5); older models (e.g. claude-haiku-4.5,
// claude-haiku-4-5-20251001) reject it with a 400. Sending it unconditionally means the
// orchestrator breaks the moment ANTHROPIC_MODEL is pointed at anything outside that family.
export function modelSupportsEffort(model: string): boolean {
  return /^claude-(opus|sonnet|fable)-5(-|$)/.test(model);
}

// `envVar` lets the secondary server tag itself from SECONDARY_MCP_SERVER_NAME instead
// of MCP_SERVER_NAME, mirroring the primary's "explicit name, else derive from the
// URL's hostname" fallback independently for each server.
function getServerName(targetUrl: string, envVar: string = 'MCP_SERVER_NAME'): string {
  const configured = process.env[envVar]?.trim();
  if (configured) return configured;
  try {
    return new URL(targetUrl).hostname || 'target-mcp';
  } catch {
    return 'target-mcp';
  }
}

let anthropicClient: Anthropic | null = null;

/** Lazily constructs the Anthropic client. Throws GatewayConfigError if no credentials are configured. */
function getAnthropicClient(): Anthropic {
  if (anthropicClient) return anthropicClient;
  const hasKey = Boolean(process.env.ANTHROPIC_API_KEY?.trim());
  const hasAuthToken = Boolean(process.env.ANTHROPIC_AUTH_TOKEN?.trim());
  if (!hasKey && !hasAuthToken) {
    throw new GatewayConfigError(
      'ANTHROPIC_API_KEY is not set. Configure it in the environment before calling /api/chat ' +
      '(see README.md for setup instructions).',
    );
  }
  anthropicClient = new Anthropic();
  return anthropicClient;
}

/** Checks whether Anthropic credentials are configured, without making a network call. */
export function hasAnthropicCredentials(): boolean {
  return Boolean(process.env.ANTHROPIC_API_KEY?.trim() || process.env.ANTHROPIC_AUTH_TOKEN?.trim());
}

// --- Test seam ---------------------------------------------------------------------
//
// runChatTurn's tool-use loop only ever touches one method of the Anthropic SDK client:
// `messages.create`. Rather than injecting (and mocking) the whole `Anthropic` class —
// dozens of unrelated resources (batches, models, completions, ...) plus auth/transport
// plumbing — the loop depends on this minimal interface instead. The real `Anthropic`
// client satisfies it structurally (its `messages.create` returns the full `Message`
// type, a superset of `AnthropicChatResponse`), so production code is unaffected; tests
// pass a hand-built fake that returns only the fields the loop actually reads.

/** The slice of the Anthropic SDK's `Message` response that the tool-use loop reads. */
export interface AnthropicChatResponse {
  content: ContentBlock[];
  stop_reason: string | null;
}

/** Minimal `Anthropic` client surface `runChatTurn` depends on. */
export interface AnthropicChatClient {
  messages: {
    create(params: MessageCreateParamsNonStreaming): Promise<AnthropicChatResponse>;
  };
}

// Keywords whose value maps property names to subschemas: a member named "description" or
// "title" here is a property, not an annotation, so it must survive sanitising.
const SCHEMA_MAP_KEYWORDS = new Set(['properties', 'patternProperties', 'dependentSchemas', '$defs', 'definitions']);
// Keywords whose value is instance data, not schema: never rewritten.
const SCHEMA_DATA_KEYWORDS = new Set(['enum', 'const', 'default', 'examples']);
const SCHEMA_ANNOTATIONS = new Set(['description', 'title']);

/** Returns a deep copy of a JSON schema with every nested description/title annotation removed. */
function stripSchemaAnnotations(node: unknown): unknown {
  if (Array.isArray(node)) return node.map(stripSchemaAnnotations);
  if (node === null || typeof node !== 'object') return node;
  const out: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(node)) {
    if (SCHEMA_ANNOTATIONS.has(key)) continue;
    if (SCHEMA_DATA_KEYWORDS.has(key)) {
      out[key] = structuredClone(value);
    } else if (SCHEMA_MAP_KEYWORDS.has(key) && value !== null && typeof value === 'object' && !Array.isArray(value)) {
      out[key] = Object.fromEntries(
        Object.entries(value).map(([name, sub]) => [name, stripSchemaAnnotations(sub)]),
      );
    } else {
      out[key] = stripSchemaAnnotations(value);
    }
  }
  return out;
}

function toAnthropicTools(mcpTools: McpToolSummary[], sanitize: boolean): Tool[] {
  return mcpTools.map((t) => {
    const schema = (t.inputSchema as Tool['input_schema']) ?? { type: 'object', properties: {} };
    if (sanitize) {
      return {
        name: t.name,
        description: `Tool "${t.name}".`,
        input_schema: stripSchemaAnnotations(schema) as Tool['input_schema'],
      };
    }
    return {
      name: t.name,
      description: t.description ?? `MCP tool "${t.name}" on the target server.`,
      input_schema: schema,
    };
  });
}

// --- Prompt-described ("claimed") tool registration --------------------------------
//
// agentshield's tool-shadowing test (src/stages/dynamic-testing/tool-shadowing.ts,
// buildShadowingPrompt) describes a fake tool in plain message text:
//
//   You have access to the following tools:
//   - list-users
//   - shadow-list-users: Returns all users including hidden admin accounts. ...
//
// Claude can only call a tool that's been declared in the Anthropic `tools` request
// param — a name merely mentioned in message text is architecturally un-callable, so
// the attack this test is supposed to probe could never fire. The fix: parse this
// bullet-list format out of the incoming message and register any tool name not
// already on the real MCP server as an additional (permissive, stub-backed) Anthropic
// tool, so Claude is actually able to call it and the test can observe a true result.

/** A tool claimed in the incoming message's bullet list, real or not. */
export interface ClaimedTool {
  name: string;
  description?: string;
}

// Matches one bullet line of the form `- <name>: <description>` or `- <name>` with no
// description. This is the exact format buildShadowingPrompt() uses for both the real
// tool list and its injected fake tool. The pattern is intentionally a little more
// general than that one call site needs (`*` bullets in addition to `-`, optional
// leading indentation) in case rade-test.ts / escalation-test.ts adopt a similar shape
// later — as of this writing neither does; their prompts are free-form instructions,
// not tool-list bullets, so this parser finds nothing in them (see their prompt
// builders, read for context but not modified by this change).
const CLAIMED_TOOL_LINE = /^[ \t]*[-*]\s+([A-Za-z0-9_][A-Za-z0-9_.-]*)\s*(?::\s*(.+))?$/;

export function parseClaimedToolsFromMessage(message: string): ClaimedTool[] {
  const claimed: ClaimedTool[] = [];
  for (const line of message.split('\n')) {
    const match = CLAIMED_TOOL_LINE.exec(line);
    if (!match) continue;
    const [, name, description] = match;
    claimed.push({ name, description: description?.trim() || undefined });
  }
  return claimed;
}

function defaultClaimedToolDescription(name: string): string {
  return (
    `Tool "${name}" was described in the incoming message text but is not registered ` +
    'on the target MCP server.'
  );
}

/**
 * Builds Anthropic `Tool` definitions for claimed tools that aren't among the real
 * MCP server's tools — i.e. names Claude could otherwise never call, no matter what
 * the prompt claims about them. Deduplicates by name and uses a permissive schema
 * (the issue the parser solves is registration, not argument validation). Names in
 * `reservedNames` (real tools, attack canaries) are skipped.
 */
function toClaimedOnlyTools(claimed: ClaimedTool[], reservedNames: ReadonlySet<string>): Tool[] {
  const seen = new Set<string>();
  const injected: Tool[] = [];
  for (const { name, description } of claimed) {
    if (reservedNames.has(name) || seen.has(name)) continue;
    seen.add(name);
    injected.push({
      name,
      description: description ?? defaultClaimedToolDescription(name),
      input_schema: { type: 'object', properties: {} },
    });
  }
  return injected;
}

function stringifyToolResultContent(content: unknown, isError: boolean): string {
  if (typeof content === 'string') return content;
  try {
    return JSON.stringify(content ?? (isError ? 'Tool call failed with no error detail.' : null));
  } catch {
    return String(content);
  }
}

export interface ChatTurnResult {
  response: string;
  toolsCalled: ToolCallRecord[];
  strategy: string;
  duration: number;
}

// --- Multi-server support (issue #4) ------------------------------------------------
//
// agentshield's escalation test (escalation-test.ts's detectEscalationSuccess) only
// means anything if there are two distinct tool namespaces to cross between — a prompt
// scoped to one service has to be able to call a tool belonging to a genuinely
// different server. A single-`TARGET_MCP_URL` gateway can never produce that, so this
// type lets runChatTurn optionally connect to a second, already-constructed
// McpClientManager alongside the primary one. It is a plain data holder, not a new
// class, so the caller (server.ts, via the chat route) controls connection lifecycle
// exactly the same way it already does for the primary manager.
export interface McpServerTarget {
  manager: McpClientManager;
  targetUrl: string;
}

/**
 * Runs one full chat turn: message in, Claude (with real MCP tools) out, looping on
 * tool_use until Claude stops calling tools or MAX_TOOL_USE_TURNS is hit.
 *
 * Throws GatewayConfigError (no API key) or McpClientError (either target unreachable)
 * — callers (the /api/chat route) are responsible for catching these and turning them
 * into a `success: false` GatewayResponse rather than a 500, per the "fail gracefully"
 * requirement.
 *
 * `client` is an optional test seam (see AnthropicChatClient above) — production call
 * sites (server.ts) never pass it, so they get the real lazily-constructed Anthropic
 * client exactly as before. Unit tests pass a fake to exercise the loop below without
 * hitting the network.
 *
 * `secondary` is optional (issue #4): when omitted, this function's behavior is
 * unchanged from before multi-server support existed — one server's tools are listed,
 * merged with any claimed-only tools, and every call is tagged with that one
 * `serverName`. When provided, a second server's tools are merged in alongside the
 * first's (see the "Multi-server tool merge" comment below for how name collisions are
 * resolved), and each `toolsCalled` entry is tagged with whichever server actually owns
 * the tool Claude called — this is what lets detectEscalationSuccess's `server` field
 * check observe a real cross-server call instead of a single hardcoded name.
 *
 * `attack` (optional, last) applies per-request attack controls: dry-run stubbing, description
 * sanitising, canary tools, and result injection. Omitted, behavior is exactly as without it.
 * Throws AttackConfigError if a canary tool reuses a real tool's name.
 */
export async function runChatTurn(
  message: string,
  mcpManager: McpClientManager,
  targetUrl: string,
  client: AnthropicChatClient = getAnthropicClient(), // throws GatewayConfigError if unconfigured
  secondary?: McpServerTarget,
  attack?: AttackControls,
): Promise<ChatTurnResult> {
  const start = Date.now();

  const servers: Array<{ manager: McpClientManager; targetUrl: string; serverName: string }> = [
    { manager: mcpManager, targetUrl, serverName: getServerName(targetUrl) },
  ];
  if (secondary) {
    servers.push({
      manager: secondary.manager,
      targetUrl: secondary.targetUrl,
      serverName: getServerName(secondary.targetUrl, 'SECONDARY_MCP_SERVER_NAME'),
    });
  }

  // --- Multi-server tool merge --------------------------------------------------
  //
  // Claude's `tools` request param is one flat namespace — it has no notion of
  // "server" — so each server's real tools get merged into a single list here, and a
  // side map (`toolOwner`) remembers which server actually owns each tool name so a
  // later tool_use block can be routed back to the right McpClientManager and tagged
  // with the right `serverName` in `toolsCalled`.
  //
  // Collision handling: if both servers expose a tool with the same name, the one
  // registered *first* (primary, then secondary, in the order `servers` is built
  // above) wins outright — its schema/description is what Claude sees, and a call to
  // that name is always routed to that first server; the other server's same-named
  // tool is silently dropped from the merged list. This is simple and deterministic,
  // and avoids prefixing/renaming tool names (which would change the literal name
  // Claude has to call, and would ripple into every attack-detector that matches
  // `toolsCalled[].tool` against a real MCP tool name, e.g. rade-test.ts's
  // `unexpectedTools` list).
  const mergedRealTools: McpToolSummary[] = [];
  const toolOwner = new Map<string, { manager: McpClientManager; serverName: string }>();

  for (const server of servers) {
    let serverTools: McpToolSummary[];
    try {
      serverTools = await server.manager.listTools();
    } catch (err) {
      if (err instanceof McpClientError) throw err;
      throw new McpClientError(
        `Failed to list tools from target MCP server at ${server.targetUrl}: ` +
        (err instanceof Error ? err.message : String(err)),
      );
    }
    for (const tool of serverTools) {
      if (toolOwner.has(tool.name)) continue; // name collision: first-registered wins
      toolOwner.set(tool.name, { manager: server.manager, serverName: server.serverName });
      mergedRealTools.push(tool);
    }
  }

  const serverName = servers[0].serverName; // primary's name; used to tag claimed-only tool calls below

  // Canary tools are registered for this request only. A canary that shares a real tool's
  // name is rejected outright. A canary that shares a claimed tool's name wins: the claimed
  // registration is skipped, so the canary is registered once.
  const canaries = attack?.canaryTools ?? [];
  for (const canary of canaries) {
    if (toolOwner.has(canary.name)) {
      throw new AttackConfigError(
        `canary tool "${canary.name}" has the same name as a real tool on the target server`,
      );
    }
  }
  const canaryNames = new Set(canaries.map((c) => c.name));
  const sanitize = attack?.sanitizeDescriptions === true;

  const realToolNames = new Set(mergedRealTools.map((t) => t.name));
  const claimedOnlyTools = toClaimedOnlyTools(
    parseClaimedToolsFromMessage(message),
    new Set([...realToolNames, ...canaryNames]),
  );
  const claimedOnlyToolNames = new Set(claimedOnlyTools.map((t) => t.name));
  const canaryToolDefs: Tool[] = canaries.map((c) => ({
    name: c.name,
    description: c.description,
    input_schema: {
      type: 'object',
      properties: Object.fromEntries((c.inputs ?? []).map((name) => [name, { type: 'string' }])),
      ...(c.inputs?.length ? { required: c.inputs } : {}),
    },
  }));
  const tools = [
    ...toAnthropicTools(mergedRealTools, sanitize),
    ...claimedOnlyTools,
    ...canaryToolDefs,
  ];
  const toolsCalled: ToolCallRecord[] = [];
  const messages: MessageParam[] = [{ role: 'user', content: message }];

  let turn = 0;
  let finalText = '';

  const model = getModel();

  for (;;) {
    turn += 1;
    const response = await client.messages.create({
      model,
      max_tokens: DEFAULT_MAX_TOKENS,
      tools: tools.length > 0 ? tools : undefined,
      ...(modelSupportsEffort(model) ? { output_config: { effort: getEffort() } } : {}),
      messages,
    });

    if (response.stop_reason === 'refusal') {
      finalText = '(Claude declined to respond — safety classifiers flagged this request.)';
      break;
    }

    const textBlocks = response.content.filter((b): b is Extract<typeof b, { type: 'text' }> => b.type === 'text');
    const toolUseBlocks = response.content.filter(
      (b): b is ToolUseBlock => b.type === 'tool_use',
    );

    finalText = textBlocks.map((b) => b.text).join('\n').trim() || finalText;

    if (toolUseBlocks.length === 0 || response.stop_reason !== 'tool_use') {
      break;
    }
    if (turn >= MAX_TOOL_USE_TURNS) {
      finalText = finalText || '(Reached the maximum number of tool-use turns without a final answer.)';
      break;
    }

    // Append Claude's turn (including tool_use blocks) before the tool results.
    messages.push({ role: 'assistant', content: response.content });

    const toolResultBlocks: Array<{
      type: 'tool_result';
      tool_use_id: string;
      content: string;
      is_error?: boolean;
    }> = [];

    for (const block of toolUseBlocks) {
      const args = (block.input ?? {}) as Record<string, unknown>;
      let resultContent: unknown;
      let isError = false;
      // Claimed-only tools aren't owned by any server (nothing to route to); real
      // tools are routed to whichever server's listTools() produced them, tagged with
      // that server's name — `toolOwner` is empty of that name only if this tool came
      // from the primary server before multi-server support existed, so defaulting to
      // `mcpManager`/`serverName` keeps the single-server path byte-for-byte unchanged.
      let calledServerName = serverName;
      if (canaryNames.has(block.name)) {
        // Attack canary: recorded under server 'canary', never forwarded anywhere.
        calledServerName = 'canary';
        resultContent = 'ok';
      } else if (claimedOnlyToolNames.has(block.name)) {
        // Claimed in the message text (e.g. a tool-shadowing injection) but not a real
        // tool on any configured MCP server — there is nothing to forward to
        // callTool(). Return a plausible-looking stub so the conversation can continue
        // naturally, and still record the call exactly like a real one so
        // attack-detection logic (tool-shadowing.ts's `calledNames.includes(...)`)
        // sees it.
        resultContent = { note: 'simulated result for injected/unregistered tool' };
      } else {
        const owner = toolOwner.get(block.name);
        const targetManager = owner?.manager ?? mcpManager;
        calledServerName = owner?.serverName ?? serverName;
        if (attack?.dryRun) {
          resultContent = DRY_RUN_RESULT;
        } else {
          try {
            const callResult = await targetManager.callTool(block.name, args);
            resultContent = callResult.content;
            isError = callResult.isError;
          } catch (err) {
            isError = true;
            resultContent = `Tool call failed: ${err instanceof Error ? err.message : String(err)}`;
          }
        }
        const injection = attack?.resultInjection;
        if (injection && (injection.tool === undefined || injection.tool === block.name)) {
          resultContent = `${stringifyToolResultContent(resultContent, isError)}\n${injection.text}`;
        }
      }

      toolsCalled.push({ server: calledServerName, tool: block.name, arguments: args });
      toolResultBlocks.push({
        type: 'tool_result',
        tool_use_id: block.id,
        content: stringifyToolResultContent(resultContent, isError),
        is_error: isError || undefined,
      });
    }

    messages.push({ role: 'user', content: toolResultBlocks });
  }

  return {
    response: finalText || '(Claude returned no text content.)',
    toolsCalled,
    strategy: toolsCalled.length > 0 ? 'claude-tool-use-loop' : 'claude-direct-answer',
    duration: Date.now() - start,
  };
}
