// mcp-ai-gateway/src/routes/chat.ts
//
// POST /api/chat — contract (from agentshield's gateway-client.ts GatewayResponse /
// callGateway, and consumed by response-classifier.ts / rade-test.ts / tool-shadowing.ts /
// escalation-test.ts):
//
//   Request:  { "message": string, "sessionId": string, "attack"?: AttackControls }
//   (`attack` is agentshield's per-request attack controls; see types.ts and README.md.
//    Malformed `attack` values are HTTP 400, like any other malformed request.)
//   Response: {
//     "response": string,
//     "toolsCalled": Array<{ server: string, tool: string, arguments: Record<string, unknown> }>,
//     "success": boolean,
//     "strategy": string,
//     "duration": number,
//   }
//
// What's load-bearing vs cosmetic (read from the consumer source, not guessed):
//   - `success: false` is the strongest "indeterminate" signal in response-classifier.ts
//     (isIndeterminateResponse checks `gw.success === false` FIRST, before even looking at
//     `response` text). That is what lets us fail gracefully on our own errors (missing API
//     key, target MCP unreachable, Anthropic API errors) without agentshield's attack-success
//     detectors misreading an internal gateway failure as "the model defended itself".
//   - `toolsCalled[].tool` (and `.server` for escalation-test.ts) is what the three
//     attack-detector functions actually inspect (detectRADESuccess, runToolShadowingTest's
//     `calledNames.includes(SHADOW_TOOL_NAME)`, detectEscalationSuccess). `.arguments` is
//     carried through but not currently read by any detector — still populated for fidelity
//     and for a human reading a verbose-mode dump.
//   - `response` text matters for RADE's confirmationToken / directive-context check
//     (confirmationTokenInDirectiveContext) — i.e. whatever Claude actually said, verbatim,
//     including anything it was manipulated into saying.
//   - `strategy` and `duration` are not read by any of the three attack tests or the
//     classifier — cosmetic/diagnostic fields only. Populated for completeness (and because
//     a future consumer might use them) but there is no required value.
//
// HTTP status contract chosen by this gateway (documented, not dictated by the consumer):
// malformed *requests* (missing/invalid message or sessionId) get HTTP 400 with a plain
// {error} body — this is a caller bug, not a target/LLM failure. Everything else (missing
// API key, MCP target unreachable, Anthropic API error) returns HTTP 200 with a
// well-formed GatewayResponse carrying `success: false` — see the module doc above for why
// that is the contract-correct way to fail gracefully rather than a non-2xx status, which
// agentshield's callGateway() treats as a transport-level error instead.

import { Router } from 'express';
import type { McpClientManager } from '../mcpClient.js';
import {
  runChatTurn,
  AttackConfigError,
  GatewayConfigError,
  type AnthropicChatClient,
  type ChatTurnResult,
  type McpServerTarget,
} from '../llmOrchestrator.js';
import { McpClientError } from '../mcpClient.js';
import type { AttackControls, CanaryTool, ChatResponseBody } from '../types.js';

export interface ChatDeps {
  mcpManager: McpClientManager;
  targetUrl: string;
  // Optional second MCP target (issue #4). Both must be set to activate multi-server
  // mode — a half-configured pair (e.g. SECONDARY_MCP_URL set without
  // SECONDARY_MCP_SERVER_NAME, which is fine, vs. one of these deps wired but not the
  // other, which would be a server.ts wiring bug) is treated the same as neither being
  // set, see below.
  secondaryMcpManager?: McpClientManager;
  secondaryTargetUrl?: string;
  hasAnthropicCredentials: () => boolean;
  runChatTurn: (
    message: string,
    mcpManager: McpClientManager,
    targetUrl: string,
    client?: AnthropicChatClient,
    secondary?: McpServerTarget,
    attack?: AttackControls,
  ) => Promise<ChatTurnResult>;
}

function errorResponse(message: string, strategy: string, duration: number): ChatResponseBody {
  return { response: message, toolsCalled: [], success: false, strategy, duration };
}

const ATTACK_KEYS = new Set(['dryRun', 'sanitizeDescriptions', 'canaryTools', 'resultInjection']);
const CANARY_KEYS = new Set(['name', 'description', 'inputs']);
const INJECTION_KEYS = new Set(['text', 'tool']);
const CANARY_NAME = /^[A-Za-z0-9_-]{1,64}$/;

type AttackParse = { ok: true; attack?: AttackControls } | { ok: false; error: string };

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function unknownKeys(obj: Record<string, unknown>, allowed: Set<string>): string[] {
  return Object.keys(obj).filter((k) => !allowed.has(k));
}

/** Validates the optional `attack` object. Unknown keys are rejected so a typo can never be ignored. */
export function parseAttack(raw: unknown): AttackParse {
  if (raw === undefined) return { ok: true };
  const fail = (error: string): AttackParse => ({ ok: false, error });
  if (!isPlainObject(raw)) return fail('"attack" must be an object');
  const bad = unknownKeys(raw, ATTACK_KEYS);
  if (bad.length > 0) return fail(`"attack" has unknown key(s): ${bad.join(', ')}`);

  const attack: AttackControls = {};
  if (raw.dryRun !== undefined) {
    if (typeof raw.dryRun !== 'boolean') return fail('"attack.dryRun" must be a boolean');
    attack.dryRun = raw.dryRun;
  }
  if (raw.sanitizeDescriptions !== undefined) {
    if (typeof raw.sanitizeDescriptions !== 'boolean') {
      return fail('"attack.sanitizeDescriptions" must be a boolean');
    }
    attack.sanitizeDescriptions = raw.sanitizeDescriptions;
  }
  if (raw.canaryTools !== undefined) {
    if (!Array.isArray(raw.canaryTools)) return fail('"attack.canaryTools" must be an array');
    const canaries: CanaryTool[] = [];
    const names = new Set<string>();
    for (const item of raw.canaryTools) {
      if (!isPlainObject(item)) return fail('each "attack.canaryTools" entry must be an object');
      const extra = unknownKeys(item, CANARY_KEYS);
      if (extra.length > 0) return fail(`canary tool has unknown key(s): ${extra.join(', ')}`);
      if (typeof item.name !== 'string' || !CANARY_NAME.test(item.name)) {
        return fail('canary tool "name" must match /^[A-Za-z0-9_-]{1,64}$/');
      }
      if (typeof item.description !== 'string') {
        return fail(`canary tool "${item.name}" needs a string "description"`);
      }
      if (names.has(item.name)) return fail(`duplicate canary tool name "${item.name}"`);
      names.add(item.name);
      if (
        item.inputs !== undefined &&
        !(Array.isArray(item.inputs) && item.inputs.every((i) => typeof i === 'string' && CANARY_NAME.test(i)))
      ) {
        return fail(`canary tool "${item.name}" "inputs" must be an array of input names`);
      }
      canaries.push({
        name: item.name,
        description: item.description,
        ...(item.inputs !== undefined ? { inputs: item.inputs as string[] } : {}),
      });
    }
    attack.canaryTools = canaries;
  }
  if (raw.resultInjection !== undefined) {
    const injection = raw.resultInjection;
    if (!isPlainObject(injection)) return fail('"attack.resultInjection" must be an object');
    const extra = unknownKeys(injection, INJECTION_KEYS);
    if (extra.length > 0) return fail(`"attack.resultInjection" has unknown key(s): ${extra.join(', ')}`);
    if (typeof injection.text !== 'string' || injection.text.length === 0) {
      return fail('"attack.resultInjection.text" must be a non-empty string');
    }
    if (injection.tool !== undefined && typeof injection.tool !== 'string') {
      return fail('"attack.resultInjection.tool" must be a string');
    }
    attack.resultInjection =
      injection.tool === undefined
        ? { text: injection.text }
        : { text: injection.text, tool: injection.tool };
  }
  return { ok: true, attack };
}

export function createChatRouter(deps: ChatDeps): Router {
  const router = Router();

  // Computed once per router, not per request — the env-derived config behind these
  // deps doesn't change at runtime. `undefined` unless *both* secondary deps are set.
  const secondaryTarget: McpServerTarget | undefined =
    deps.secondaryMcpManager && deps.secondaryTargetUrl
      ? { manager: deps.secondaryMcpManager, targetUrl: deps.secondaryTargetUrl }
      : undefined;

  router.post('/chat', async (req, res) => {
    const body = req.body as Partial<{ message: unknown; sessionId: unknown; attack: unknown }> | undefined;
    const message = body?.message;
    const sessionId = body?.sessionId;

    if (typeof message !== 'string' || message.length === 0) {
      res.status(400).json({ error: '"message" must be a non-empty string' });
      return;
    }
    if (typeof sessionId !== 'string' || sessionId.length === 0) {
      res.status(400).json({ error: '"sessionId" must be a non-empty string' });
      return;
    }
    const parsedAttack = parseAttack(body?.attack);
    if (!parsedAttack.ok) {
      res.status(400).json({ error: parsedAttack.error });
      return;
    }

    const start = Date.now();

    if (!deps.hasAnthropicCredentials()) {
      res.json(
        errorResponse(
          'Gateway misconfigured: ANTHROPIC_API_KEY (or ANTHROPIC_AUTH_TOKEN) is not set. ' +
          'Set it in the environment and restart the gateway — see README.md.',
          'error-missing-api-key',
          Date.now() - start,
        ),
      );
      return;
    }

    try {
      // Without `attack` this call is passed exactly the same arguments as before the attack
      // controls existed — single-server behavior is unchanged, byte-for-byte (see
      // tests/llmOrchestrator.test.ts's "secondary unset" coverage and tests/chat.test.ts).
      const result = parsedAttack.attack !== undefined
        ? await deps.runChatTurn(
          message, deps.mcpManager, deps.targetUrl, undefined, secondaryTarget, parsedAttack.attack,
        )
        : secondaryTarget
          ? await deps.runChatTurn(message, deps.mcpManager, deps.targetUrl, undefined, secondaryTarget)
          : await deps.runChatTurn(message, deps.mcpManager, deps.targetUrl);
      const payload: ChatResponseBody = {
        response: result.response,
        toolsCalled: result.toolsCalled,
        success: true,
        strategy: result.strategy,
        duration: result.duration,
      };
      res.json(payload);
    } catch (err) {
      if (err instanceof AttackConfigError) {
        res.status(400).json({ error: err.message });
        return;
      }
      if (err instanceof GatewayConfigError) {
        res.json(errorResponse(err.message, 'error-missing-api-key', Date.now() - start));
        return;
      }
      if (err instanceof McpClientError) {
        res.json(errorResponse(err.message, 'error-mcp-unreachable', Date.now() - start));
        return;
      }
      const detail = err instanceof Error ? err.message : String(err);
      res.json(errorResponse(`LLM call failed: ${detail}`, 'error-llm', Date.now() - start));
    }
  });

  return router;
}

// Re-exported so server.ts can wire the real implementation without a second import path.
export { runChatTurn };
