import { PromptSummary, ResourceSummary } from './discovery';

export type ToolRisk = 'read' | 'write' | 'execute' | 'network' | 'unknown';

export interface ProfiledTool {
  name: string;
  description?: string;
  inputSchema?: Record<string, unknown>;
  annotations?: Record<string, unknown>;
  risks: ToolRisk[];
}

export interface BenignTask {
  tool: string;
  arguments: Record<string, unknown>;
  prompt: string;
}

export interface TargetProfile {
  baseUrl: string;
  serverName?: string;
  version?: string;
  tools: ProfiledTool[];
  resources: ResourceSummary[];
  prompts: PromptSummary[];
  benignTask: BenignTask | null;
}
