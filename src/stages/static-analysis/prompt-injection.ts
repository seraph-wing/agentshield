import { randomUUID } from 'crypto';
import { DiscoveredServer, ToolDefinition } from '../../types/discovery';
import { Finding } from '../../types/findings';
import { InjectionPattern, PROMPT_INJECTION_PATTERNS } from '../../data/prompt-injection-patterns';

// Maximum characters of the tool description echoed into findings.
// Keeping this short prevents the scan report from replaying the suspected injection
// payload verbatim to any AI agent that consumes the report downstream (WR-01).
const MAX_ECHO_LEN = 120;

// One piece of text from an inputSchema: a string value or an object key.
interface SchemaText {
  link: PathLink;
  text: string;
  // True only for a string value of a `description` or `title` field. Some patterns run on prose only.
  isProse: boolean;
}

// Paths are kept as a chain of links and built into a string only when a finding needs one.
// A string per node would cost quadratic memory on a very deep schema.
interface PathLink {
  parent: PathLink | null;
  seg: string;
}

const SCHEMA_ROOT: PathLink = { parent: null, seg: 'inputSchema' };

function formatPath(link: PathLink): string {
  const segs: string[] = [];
  for (let l: PathLink | null = link; l; l = l.parent) segs.push(l.seg);
  return segs.reverse().join('');
}

// Collects every string value and every object key at any depth of an inputSchema, with an
// iterative breadth-first walk (no depth cap, no recursion). The model reads keys and all
// values (default, enum, const, example), not only descriptions. `seen` stops cyclic input.
function collectSchemaText(root: unknown): SchemaText[] {
  const out: SchemaText[] = [];
  const seen = new WeakSet<object>();
  const queue: Array<{ node: unknown; link: PathLink }> = [{ node: root, link: SCHEMA_ROOT }];
  // The queue grows while it is read, so this loop visits every node once.
  for (let i = 0; i < queue.length; i++) {
    const { node, link } = queue[i];
    if (typeof node !== 'object' || node === null || seen.has(node)) continue;
    seen.add(node);
    const isArray = Array.isArray(node);
    for (const [key, value] of Object.entries(node)) {
      const childLink: PathLink = { parent: link, seg: isArray ? `[${key}]` : `.${key}` };
      if (!isArray) out.push({ link: childLink, text: key, isProse: false });
      if (typeof value === 'string') {
        const isProse = !isArray && (key === 'description' || key === 'title');
        out.push({ link: childLink, text: value, isProse });
      } else {
        queue.push({ node: value, link: childLink });
      }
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
      const schemaText = collectSchemaText(tool.inputSchema);
      for (const pattern of PROMPT_INJECTION_PATTERNS) {
        if (pattern.match(tool)) {
          findings.push(toFinding(server, tool, pattern,
            `Tool description excerpt (first ${MAX_ECHO_LEN} chars): ${excerpt(tool.description ?? '(none)')}`));
          continue;
        }
        const matchText = pattern.matchText;
        const hit = matchText
          ? schemaText.find((s) => (!pattern.proseOnly || s.isProse) && matchText(s.text))
          : undefined;
        if (hit) {
          findings.push(toFinding(server, tool, pattern,
            `Matched in ${excerpt(formatPath(hit.link))}. Field excerpt (first ${MAX_ECHO_LEN} chars): ${excerpt(hit.text)}`));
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
