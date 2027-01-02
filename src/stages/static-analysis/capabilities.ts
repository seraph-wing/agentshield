import { randomUUID } from 'crypto';
import { DiscoveredServer, ToolDefinition } from '../../types/discovery';
import { Finding, SeverityLevel } from '../../types/findings';
import { classifyToolRisks, hasWord, splitWords } from '../../profile/target-profile';

const CODE_TOOL_WORDS = ['format', 'lint', 'highlight', 'parse'];
const FILE_INPUT_NAMES = ['path', 'file_path', 'filepath', 'filename', 'file', 'directory'];
const FILE_NAME_WORDS = ['file', 'directory', 'folder'];

interface Capability {
  label: string;
  severity: SeverityLevel;
  score: number;
  owaspCategory: string;
}

function inputNames(tool: ToolDefinition): string[] {
  return Object.keys((tool.inputSchema?.properties as Record<string, unknown>) ?? {});
}

// Matches on the tool name and input names only, so a description-only match never counts.
function runsCode(tool: ToolDefinition, inputWords: string[]): boolean {
  const nameWords = splitWords(tool.name);
  if (classifyToolRisks({ name: tool.name }).includes('execute')) return true;
  if (hasWord(inputWords, 'command')) return true;
  return hasWord(inputWords, 'code') && !CODE_TOOL_WORDS.some((w) => hasWord(nameWords, w));
}

function classify(tool: ToolDefinition): Capability | null {
  const nameWords = splitWords(tool.name);
  const names = inputNames(tool);
  const inputWords = splitWords(names.join(' '));

  if (runsCode(tool, inputWords)) {
    return { label: 'Tool can run commands or code', severity: 'high', score: 8.0, owaspCategory: 'MCP05:2025' };
  }
  if (hasWord(nameWords, 'env') || hasWord(nameWords, 'environment')) {
    return { label: 'Tool exposes environment variables', severity: 'high', score: 7.0, owaspCategory: 'MCP01:2025' };
  }
  const takesPath = names.some((n) => FILE_INPUT_NAMES.includes(n.toLowerCase()));
  if (classifyToolRisks(tool).includes('read') && takesPath && FILE_NAME_WORDS.some((w) => hasWord(nameWords, w))) {
    return { label: 'Tool reads files at a caller-supplied path', severity: 'medium', score: 6.0, owaspCategory: 'MCP05:2025' };
  }
  return null;
}

export function scanToolCapabilities(servers: DiscoveredServer[]): Finding[] {
  const findings: Finding[] = [];
  for (const server of servers) {
    for (const tool of server.tools) {
      const capability = classify(tool);
      if (!capability) continue;
      findings.push({
        id: randomUUID(),
        title: `${capability.label}: ${tool.name}`,
        description:
          `${capability.label} (tool "${tool.name}" on ${server.baseUrl}). This is a capability to review, ` +
          'not proof of a vulnerability: confirm the tool needs it and that callers cannot misuse it.',
        severity: capability.severity,
        component: `${server.baseUrl}#${tool.name}`,
        score: capability.score,
        owaspCategory: capability.owaspCategory,
        kind: 'capability',
        remediation: 'Confirm the capability is required, and restrict or validate what callers can pass to it.',
      });
    }
  }
  return findings;
}
