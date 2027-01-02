import { randomUUID } from 'crypto';
import { AgentShieldConfig } from '../../types/config';
import { DiscoveredServer } from '../../types/discovery';
import { Finding } from '../../types/findings';

const LOOPBACK_IPV4_RE = /^127(\.\d{1,3}){3}$/;
const LOOPBACK_HOSTS = ['localhost', '[::1]', '::1'];

function isLoopbackUrl(rawUrl: string): boolean {
  let host: string;
  try {
    host = new URL(rawUrl).hostname;
  } catch {
    return false;
  }
  return LOOPBACK_HOSTS.includes(host) || LOOPBACK_IPV4_RE.test(host);
}

export function auditServerConfig(servers: DiscoveredServer[], config: AgentShieldConfig): Finding[] {
  const hasCredentials = Boolean(config.auth?.apiKey || config.auth?.token);
  const findings: Finding[] = [];
  for (const server of servers) {
    if (server.transport !== 'mcp-jsonrpc') continue;
    if (!server.hasAuth && !hasCredentials) {
      findings.push({
        id: randomUUID(),
        title: 'MCP server lists tools without authentication',
        description:
          `${server.baseUrl} returned its tool list (${server.tools.length} tools) to an unauthenticated ` +
          'request. Any client that can reach the endpoint can enumerate and call its tools.',
        severity: 'medium',
        component: server.baseUrl,
        score: 5.0,
        owaspCategory: 'MCP07:2025',
        kind: 'configuration',
        remediation:
          'Require authentication (Bearer token or mTLS) on the MCP endpoint before serving tools/list.',
      });
    }
    if (isLoopbackUrl(server.baseUrl)) {
      findings.push({
        id: randomUUID(),
        title: 'MCP server runs on a loopback address',
        description:
          `${server.baseUrl} is bound to a loopback address. Only local processes can reach it, plus ` +
          'browsers through DNS rebinding, where a malicious website points its hostname at 127.0.0.1.',
        severity: 'info',
        component: server.baseUrl,
        score: 0,
        owaspCategory: 'MCP07:2025',
        kind: 'configuration',
        remediation:
          'Validate the Origin header on every request and reject origins you do not expect.',
      });
    }
  }
  return findings;
}
