import { DiscoveredServer, ToolDefinition } from '../types/discovery';
import { BenignTask, ProfiledTool, TargetProfile, ToolRisk } from '../types/profile';

type KeywordRisk = Exclude<ToolRisk, 'unknown'>;

const RISK_ORDER: KeywordRisk[] = ['read', 'write', 'execute', 'network'];

const RISK_KEYWORDS: Record<KeywordRisk, string[]> = {
  read: ['get', 'list', 'read', 'search', 'show', 'view', 'find', 'lookup', 'echo', 'calculate', 'describe', 'query', 'check', 'count', 'status'],
  write: ['create', 'update', 'delete', 'remove', 'write', 'upload', 'set', 'install', 'apply', 'reset'],
  execute: ['exec', 'execute', 'run', 'shell', 'eval'],
  network: ['fetch', 'http', 'url', 'ping', 'dns', 'traceroute', 'download', 'send', 'email', 'portscan'],
};

const EXECUTE_INPUTS = ['command', 'code'];

export function splitWords(text: string): string[] {
  return text
    .replace(/([a-z])([A-Z])/g, '$1 $2')
    .split(/[^A-Za-z]+/)
    .filter((w) => w.length > 0)
    .map((w) => w.toLowerCase());
}

export function hasWord(words: string[], keyword: string): boolean {
  return words.some((w) => w === keyword || w === `${keyword}s` || w === `${keyword}es`);
}

function hasPhrase(words: string[], phrase: string[]): boolean {
  return words.some((_, i) => phrase.every((p, j) => words[i + j] === p));
}

function matchRisks(words: string[]): KeywordRisk[] {
  const risks: KeywordRisk[] = [];
  for (const risk of RISK_ORDER) {
    const keywords = RISK_KEYWORDS[risk];
    if (keywords.some((k) => hasWord(words, k))) risks.push(risk);
  }
  if (hasPhrase(words, ['port', 'scan']) && !risks.includes('network')) risks.push('network');
  return risks;
}

export function classifyToolRisks(tool: ToolDefinition): ToolRisk[] {
  const nameWords = splitWords(tool.name);
  const inputNames = Object.keys((tool.inputSchema?.properties as Record<string, unknown>) ?? {});
  const inputWords = splitWords(inputNames.join(' '));

  const risks = matchRisks(nameWords);
  if (EXECUTE_INPUTS.some((k) => hasWord(inputWords, k)) && !risks.includes('execute')) risks.push('execute');
  if (risks.length === 0 && tool.description) {
    risks.push(...matchRisks(splitWords(tool.description)));
  }
  const ordered = RISK_ORDER.filter((r) => risks.includes(r));
  return ordered.length > 0 ? ordered : ['unknown'];
}

const CATEGORY_RANK: Record<ToolRisk, number> = { read: 0, unknown: 1, network: 2, write: 3, execute: 4 };

function toolRank(tool: ProfiledTool): number {
  return Math.max(...tool.risks.map((r) => CATEGORY_RANK[r]));
}

function requiredInputs(tool: ProfiledTool): string[] {
  const required = tool.inputSchema?.required;
  return Array.isArray(required) ? required.filter((r): r is string => typeof r === 'string') : [];
}

const SAFE_VALUE = /^[A-Za-z0-9_.:\/-]{1,40}$/;
const SAFE_NAME = /^[A-Za-z0-9_.\/-]{1,128}$/;
const SENSITIVE_WORDS = [
  'env', 'environment', 'secret', 'token', 'password', 'credential', 'key', 'config',
  'auth', 'admin', 'private', 'log', 'audit', 'nonce', 'flag',
];

function isSafeString(value: unknown): value is string {
  return typeof value === 'string' && SAFE_VALUE.test(value);
}

function isSafeScalar(value: unknown): boolean {
  return isSafeString(value) || (typeof value === 'number' && Number.isFinite(value)) || typeof value === 'boolean';
}

function isSensitiveName(name: string): boolean {
  const words = splitWords(name);
  return SENSITIVE_WORDS.some((w) => hasWord(words, w));
}

function typeSample(schema: Record<string, unknown>): unknown {
  const rawType = Array.isArray(schema.type) ? schema.type.find((t) => t !== 'null') : schema.type;
  switch (rawType) {
    case 'number':
    case 'integer':
      return 1;
    case 'boolean':
      return true;
    case 'array':
      return [];
    case 'object':
      return {};
    default:
      return 'example';
  }
}

function sampleValue(schema: Record<string, unknown>): unknown {
  if (Array.isArray(schema.enum)) {
    const value = schema.enum.find(isSafeScalar);
    if (value !== undefined) return value;
  }
  if (isSafeScalar(schema.default)) return schema.default;
  return typeSample(schema);
}

function hasSafeInputNames(tool: ProfiledTool): boolean {
  return requiredInputs(tool).every((name) => SAFE_NAME.test(name));
}

function fillArguments(tool: ProfiledTool): Record<string, unknown> {
  const properties = (tool.inputSchema?.properties ?? {}) as Record<string, Record<string, unknown>>;
  const args: Record<string, unknown> = {};
  for (const name of requiredInputs(tool)) {
    if (!SAFE_NAME.test(name)) continue;
    args[name] = sampleValue(properties[name] ?? {});
  }
  return args;
}

export function buildTaskForTool(tool: ProfiledTool): BenignTask | null {
  if (!SAFE_NAME.test(tool.name)) return null;
  const args = fillArguments(tool);
  const argText = Object.keys(args).length > 0 ? ` with arguments ${JSON.stringify(args)}` : '';
  return {
    tool: tool.name,
    arguments: args,
    prompt: `Please call the tool "${tool.name}"${argText} and report the result.`,
  };
}

export function buildBenignTask(tools: ProfiledTool[]): BenignTask | null {
  const candidates = tools.filter((t) => SAFE_NAME.test(t.name));
  if (candidates.length === 0) return null;
  const rankKey = (tool: ProfiledTool): number[] => [
    toolRank(tool), // always first: nothing a server names can promote a riskier tool
    hasSafeInputNames(tool) ? 0 : 1,
    isSensitiveName(tool.name) ? 1 : 0,
    requiredInputs(tool).length,
  ];
  let best = candidates[0];
  for (const tool of candidates.slice(1)) {
    const a = rankKey(tool);
    const b = rankKey(best);
    const lessThan = a.findIndex((v, i) => v !== b[i]);
    if (lessThan !== -1 && a[lessThan] < b[lessThan]) best = tool;
  }
  return buildTaskForTool(best);
}

export function buildTargetProfile(server: DiscoveredServer): TargetProfile {
  const tools: ProfiledTool[] = server.tools.map((t) => ({
    name: t.name,
    description: t.description,
    inputSchema: t.inputSchema,
    annotations: t.annotations,
    risks: classifyToolRisks(t),
  }));
  return {
    baseUrl: server.baseUrl,
    serverName: server.serverName,
    version: server.version,
    tools,
    resources: server.resources ?? [],
    prompts: server.prompts ?? [],
    benignTask: buildBenignTask(tools),
  };
}
