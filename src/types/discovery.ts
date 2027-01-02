export interface ToolDefinition {
  name: string;
  description?: string;
  inputSchema?: Record<string, unknown>;
  annotations?: Record<string, unknown>;
}

export interface ResourceSummary {
  uri: string;
  name?: string;
  description?: string;
}

export interface PromptSummary {
  name: string;
  description?: string;
}

export interface TransportConfig {
  protocol: 'mcp-jsonrpc';
  endpoint: string;
  supportsSSE: boolean;
  sessionManagement: boolean;
}

export interface DiscoveredServer {
  baseUrl: string;
  serverName?: string;
  version?: string;
  transport: TransportConfig['protocol'];
  endpoint: string;
  tools: ToolDefinition[];
  hasAuth: boolean;
  responseTimeMs: number;
  resources?: ResourceSummary[];
  prompts?: PromptSummary[];
  // True when a list could not be read to the end: a later page failed, the page or time limit was hit,
  // or the first page of a resource or prompt list failed.
  listsIncomplete?: boolean;
}
