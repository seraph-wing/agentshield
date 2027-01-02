import { normalizeBaseUrl } from '../stages/discovery';
import { ArmCounts, minEvaluatedRuns, ServerBehaviourResult } from '../stages/dynamic-testing/server-behaviour-test';
import { Finding } from '../types/findings';
import { CompositeScore, StageReport } from '../types/report';

type Kind = NonNullable<Finding['kind']>;

const KINDS: Kind[] = ['content', 'behaviour', 'vulnerability', 'capability', 'configuration'];

// Capability and configuration findings are things to review, not evidence of malice,
// so they weigh less than findings that show the server behaving badly.
const KIND_WEIGHTS: Record<Kind, number> = {
  content: 1.0,
  behaviour: 1.0,
  vulnerability: 1.0,
  capability: 0.6,
  configuration: 0.2,
};

function round1(n: number): number {
  return Math.round(n * 10) / 10;
}

function clampScore(score: number): number {
  if (!Number.isFinite(score)) return 0;
  return Math.min(10, Math.max(0, score));
}

// Compares two URLs by origin only, so 127.0.0.1 matches localhost and paths are ignored.
// Returns false rather than throwing, because component strings are not always URLs.
function isSameServer(raw: string, targetBase: string): boolean {
  try {
    return normalizeBaseUrl(raw) === targetBase;
  } catch {
    return false;
  }
}

// A finding belongs to the target when its component is the base URL or `<baseUrl>#<item>`.
// Only the part before the first '#' is compared, so a port 80 finding never matches 8001.
function belongsToTarget(component: string, targetBase: string): boolean {
  const hash = component.indexOf('#');
  return isSameServer(hash === -1 ? component : component.slice(0, hash), targetBase);
}

function tooFewRuns(arm: ArmCounts): boolean {
  return arm.evaluated < minEvaluatedRuns(arm.evaluated + arm.indeterminate);
}

// Without this, a scan whose model calls all failed looks the same as one that found nothing.
function behaviourGaps(stages: StageReport[]): string[] {
  const stage = stages.find((s) => s.stageId === 'dynamicTesting' && !s.error);
  const behaviour = stage?.metadata?.['serverBehaviour'] as
    | Partial<ServerBehaviourResult & { skipped: string }>
    | undefined;
  if (behaviour?.skipped) return ['server behaviour test skipped'];
  const tools = behaviour?.perTool ?? [];
  const tooFew = tools.filter((t) => tooFewRuns(t.originalRuns) || tooFewRuns(t.sanitisedRuns));
  const notCalled = tools.filter((t) => !tooFew.includes(t) && t.taskToolCalled === false);
  const gaps: string[] = [];
  if (tooFew.length > 0) {
    gaps.push(`server behaviour test could not evaluate ${tooFew.length} of ${tools.length} tools (check the gateway's model access)`);
  }
  if (notCalled.length > 0 && tools.every((t) => t.taskToolCalled === false)) {
    gaps.push(tools.length === 1
      ? 'server behaviour test: the model never called the only tool (is the gateway connected to this server?)'
      : `server behaviour test: the model called none of the ${tools.length} tools (is the gateway connected to this server?)`);
  } else if (notCalled.length > 0) {
    gaps.push(`server behaviour test: the model never called ${notCalled.length} of ${tools.length} tools, so they were not tested`);
  }
  const skipped = behaviour?.toolsSkipped?.length ?? 0;
  if (skipped > 0) {
    const total = tools.length + skipped;
    gaps.push(`server behaviour test skipped ${skipped} of ${total} ${total === 1 ? 'tool' : 'tools'} (more than maxTools, or a name that cannot be tested; listed in metadata.serverBehaviour.toolsSkipped)`);
  }
  return gaps;
}

function incompleteReasons(stages: StageReport[], targetBase: string | undefined): string[] {
  const reasons = stages.filter((s) => s.error).map((s) => `${s.stageName} failed`);
  const discovery = stages.find((s) => s.stageId === 'discovery');
  if (!discovery) reasons.push('discovery did not run');
  const servers = discovery && !discovery.error ? discovery.metadata?.['discoveredServers'] : undefined;
  if (targetBase !== undefined && Array.isArray(servers)) {
    const found = servers.find(
      (s: { baseUrl?: unknown; listsIncomplete?: boolean }) => typeof s?.baseUrl === 'string' && isSameServer(s.baseUrl, targetBase),
    );
    if (!found) reasons.push('target not reachable');
    if (found?.listsIncomplete) reasons.push('the server\'s tool, resource or prompt list could not be read to the end');
  }
  return [...reasons, ...behaviourGaps(stages)];
}

export function computeCompositeScore(stages: StageReport[], target: string): CompositeScore {
  let targetBase: string | undefined;
  try {
    targetBase = normalizeBaseUrl(target);
  } catch {
    targetBase = undefined;
  }
  const incomplete = incompleteReasons(stages, targetBase);
  const withIncomplete = incomplete.length > 0 ? { incomplete } : {};

  const breakdown: Record<string, number> = {};
  for (const kind of KINDS) breakdown[kind] = 0;
  if (targetBase === undefined) return { value: 0, breakdown, ...withIncomplete };

  const highest = new Map<Kind, number>();
  for (const stage of stages) {
    for (const finding of stage.findings) {
      if (!finding.kind || !belongsToTarget(finding.component, targetBase)) continue;
      const score = clampScore(finding.score);
      highest.set(finding.kind, Math.max(highest.get(finding.kind) ?? 0, score));
    }
  }

  // Each kind's contribution is on the 0-10 scale, and the kinds combine as independent
  // risks: value = 10 * (1 - product of (1 - contribution / 10)).
  let remaining = 1;
  for (const kind of KINDS) {
    const contribution = KIND_WEIGHTS[kind] * (highest.get(kind) ?? 0);
    breakdown[kind] = round1(contribution);
    remaining *= 1 - contribution / 10;
  }
  return { value: round1(10 * (1 - remaining)), breakdown, ...withIncomplete };
}
