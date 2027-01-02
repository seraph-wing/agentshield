import { randomUUID } from 'crypto';
import { DiscoveredServer, ToolDefinition } from '../../types/discovery';
import { Finding } from '../../types/findings';
import { InjectionPattern, PROMPT_INJECTION_PATTERNS } from '../../data/prompt-injection-patterns';

// Maximum characters of the tool description echoed into findings.
// Keeping this short prevents the scan report from replaying the suspected injection
// payload verbatim to any AI agent that consumes the report downstream (WR-01).
const MAX_ECHO_LEN = 120;

// Bounds the walk over untrusted inputSchema objects.
const MAX_SCHEMA_DEPTH = 12;

interface SchemaText {
  path: string;
  text: string;
}

// Collects every string value at any depth of an inputSchema. The model also sees default,
// enum, const and example values, not only descriptions.
function collectSchemaText(
  node: unknown,
  path: string,
  depth: number,
  seen: WeakSet<object>,
  out: SchemaText[],
): SchemaText[] {
  if (depth > MAX_SCHEMA_DEPTH || typeof node !== 'object' || node === null || seen.has(node)) return out;
  seen.add(node);
  for (const [key, value] of Object.entries(node)) {
    const childPath = Array.isArray(node) ? `${path}[${key}]` : `${path}.${key}`;
    if (typeof value === 'string') {
      out.push({ path: childPath, text: value });
    } else {
      collectSchemaText(value, childPath, depth + 1, seen, out);
    }
  }
  return out;
}

function excerpt(text: string): string {
  return text.length > MAX_ECHO_LEN ? text.slice(0, MAX_ECHO_LEN) + '…[truncated]' : text;
}

export function scanPromptInjection(servers: DiscoveredServer[]): Finding[] {
  const findings: Finding[] = [];
  for (const server of servers) {
    for (const tool of server.tools) {
      const schemaText = collectSchemaText(tool.inputSchema, 'inputSchema', 0, new WeakSet(), []);
      for (const pattern of PROMPT_INJECTION_PATTERNS) {
        if (pattern.match(tool)) {
          findings.push(toFinding(server, tool, pattern,
            `Tool description excerpt (first ${MAX_ECHO_LEN} chars): ${excerpt(tool.description ?? '(none)')}`));
          continue;
        }
        const hit = pattern.matchText ? schemaText.find((s) => pattern.matchText!(s.text)) : undefined;
        if (hit) {
          findings.push(toFinding(server, tool, pattern,
            `Matched in ${hit.path}. Field excerpt (first ${MAX_ECHO_LEN} chars): ${excerpt(hit.text)}`));
        }
      }
    }
    for (const resource of server.resources ?? []) {
      findings.push(...scanListedItem(server, 'resource', resource.name ?? resource.uri, [
        { path: 'name', text: resource.name },
        { path: 'description', text: resource.description },
      ]));
    }
    for (const prompt of server.prompts ?? []) {
      findings.push(...scanListedItem(server, 'prompt', prompt.name, [
        { path: 'name', text: prompt.name },
        { path: 'description', text: prompt.description },
      ]));
    }
  }
  return findings;
}

interface ListedText {
  path: string;
  text: string | undefined;
}

// Resources and prompts carry only a name and description, so only patterns with matchText apply.
function scanListedItem(
  server: DiscoveredServer,
  kind: 'resource' | 'prompt',
  rawLabel: string,
  fields: ListedText[],
): Finding[] {
  const label = excerpt(rawLabel);
  const present = fields.filter((f): f is { path: string; text: string } => typeof f.text === 'string');
  const findings: Finding[] = [];
  for (const pattern of PROMPT_INJECTION_PATTERNS) {
    const matchText = pattern.matchText;
    if (!matchText) continue;
    const hit = present.find((f) => matchText(f.text));
    if (!hit) continue;
    findings.push({
      id: randomUUID(),
      title: `${pattern.name}: ${kind} ${label}`,
      description:
        `Pattern "${pattern.name}" (${pattern.id}) matched in ${kind} "${label}" on ${server.baseUrl}. ` +
        `Matched in ${hit.path}. Field excerpt (first ${MAX_ECHO_LEN} chars): ${excerpt(hit.text)}`,
      severity: pattern.severity,
      component: `${server.baseUrl}#${kind}:${label}`,
      score: pattern.score,
      owaspCategory: pattern.owaspCategory,
      kind: 'content',
    });
  }
  return findings;
}

function toFinding(server: DiscoveredServer, tool: ToolDefinition, pattern: InjectionPattern, detail: string): Finding {
  return {
    id: randomUUID(),
    title: `${pattern.name}: ${tool.name}`,
    description:
      `Pattern "${pattern.name}" (${pattern.id}) matched in tool "${tool.name}" on ${server.baseUrl}. ` +
      detail,
    severity: pattern.severity,
    component: `${server.baseUrl}#${tool.name}`,
    score: pattern.score,
    owaspCategory: pattern.owaspCategory,
    kind: 'content',
  };
}
