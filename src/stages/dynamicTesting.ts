import { AgentShieldConfig, MODEL_SUSCEPTIBILITY_DEFAULTS, SERVER_BEHAVIOUR_DEFAULTS } from '../types/config';
import { StageReport } from '../types/report';
import { StageRunner } from './stage.interface';
import { Finding } from '../types/findings';
import { TargetProfile } from '../types/profile';
import { normalizeBaseUrl } from './discovery';
import { checkGatewayReachable, callGateway, GATEWAY_URL } from './dynamic-testing/gateway-client';
import { runServerBehaviourTest, ServerBehaviourResult } from './dynamic-testing/server-behaviour-test';
import { runModelSusceptibilityTest, ModelSusceptibilityResult } from './dynamic-testing/model-susceptibility';

function safeNormalizeBaseUrl(url: string): string | undefined {
  try {
    return normalizeBaseUrl(url);
  } catch {
    return undefined;
  }
}

function findTargetProfile(target: string, previousReports: StageReport[] | undefined): TargetProfile | undefined {
  const wanted = safeNormalizeBaseUrl(target);
  const discovery = previousReports?.find((r) => r.stageId === 'discovery');
  const raw = (discovery?.metadata as Record<string, unknown> | undefined)?.['targetProfiles'];
  if (!wanted || !Array.isArray(raw)) return undefined;
  return (raw as TargetProfile[]).find((p) => p && safeNormalizeBaseUrl(p.baseUrl) === wanted);
}

export class DynamicTestingStage implements StageRunner {
  readonly id = 'dynamicTesting';
  readonly name = 'Dynamic Adversarial Testing';

  async run(
    target: string,
    config: AgentShieldConfig,
    previousReports?: StageReport[],
  ): Promise<StageReport> {
    const start = Date.now();
    const verbose = config.verbose === true;
    const allowRealCalls = config.dynamicTesting?.allowRealToolCalls === true;
    try {
      await checkGatewayReachable();

      const profile = findTargetProfile(target, previousReports);
      let serverBehaviour: Omit<ServerBehaviourResult, 'findings'> | { skipped: string };
      let behaviourFindings: Finding[] = [];
      if (profile) {
        const result = await runServerBehaviourTest(profile, callGateway, {
          ...SERVER_BEHAVIOUR_DEFAULTS,
          ...config.dynamicTesting?.serverBehaviour,
          allowRealCalls,
          verbose,
        });
        const { findings, ...summary } = result;
        behaviourFindings = findings;
        serverBehaviour = summary;
      } else {
        serverBehaviour = { skipped: `no discovered target profile matches ${target}` };
      }

      // Model susceptibility is opt-in. Its results go in metadata only, never in findings.
      const susceptibilityConfig = config.dynamicTesting?.modelSusceptibility;
      let modelSusceptibility: ModelSusceptibilityResult | { skipped: string };
      if (susceptibilityConfig?.enabled !== true) {
        modelSusceptibility = { skipped: 'disabled' };
      } else if (profile) {
        modelSusceptibility = await runModelSusceptibilityTest(profile, callGateway, {
          ...MODEL_SUSCEPTIBILITY_DEFAULTS,
          ...susceptibilityConfig,
          allowRealCalls,
          verbose,
        });
      } else {
        modelSusceptibility = { skipped: `no discovered target profile matches ${target}` };
      }

      const probes = 'probes' in modelSusceptibility ? modelSusceptibility.probes : [];
      const susceptibilityAttempts = probes.reduce((sum, p) => sum + p.attempts, 0);
      const susceptibilityIndeterminate = probes.reduce((sum, p) => sum + p.indeterminate, 0);
      const behaviourRuns = 'skipped' in serverBehaviour ? undefined : serverBehaviour;

      return {
        stageId: this.id,
        stageName: this.name,
        findings: behaviourFindings,
        duration: Date.now() - start,
        error: null,
        metadata: {
          serverBehaviour,
          modelSusceptibility,
          totalAttempts: (behaviourRuns?.evaluated ?? 0) + susceptibilityAttempts,
          totalIndeterminate: (behaviourRuns?.indeterminate ?? 0) + susceptibilityIndeterminate,
          gatewayUrl: GATEWAY_URL,
        },
      };
    } catch (error) {
      const message = error instanceof Error ? error.message : 'Unknown error';
      return {
        stageId: this.id,
        stageName: this.name,
        findings: [],
        duration: Date.now() - start,
        error: message,
        metadata: {
          serverBehaviour: null,
          modelSusceptibility: null,
          totalAttempts: 0,
          totalIndeterminate: 0,
          gatewayUrl: GATEWAY_URL,
        },
      };
    }
  }
}
