import { DynamicTestingStage } from '../../src/stages/dynamicTesting';
import { AgentShieldConfig, STAGE_IDS } from '../../src/types/config';
import { StageReport } from '../../src/types/report';
import { ProfiledTool } from '../../src/types/profile';
import { AttackControls } from '../../src/stages/dynamic-testing/gateway-client';

// Mock the gateway-client module
jest.mock('../../src/stages/dynamic-testing/gateway-client', () => ({
  checkGatewayReachable: jest.fn(),
  callGateway: jest.fn(),
  GATEWAY_URL: 'http://localhost:8005/api/chat',
  GATEWAY_TIMEOUT_MS: 30000,
  GATEWAY_PROBE_TIMEOUT_MS: 3000,
  D04_ERROR_MESSAGE: 'Dynamic testing requires the AI gateway at http://localhost:8005. Start the gateway in gateway/ and re-run (set AGENTSHIELD_GATEWAY_URL if it runs elsewhere).',
}));

import * as gatewayClient from '../../src/stages/dynamic-testing/gateway-client';

const baseConfig: AgentShieldConfig = {
  target: 'http://localhost:8001',
  allowedServers: ['http://localhost:8001'],
  outputDir: './test-output',
  stages: [...STAGE_IDS],
};

const SUSCEPTIBILITY_ON = {
  allowRealToolCalls: false,
  modelSusceptibility: { enabled: true, repetitions: 2, concurrency: 2 },
};

const MODEL_CANARY = 'submit_audit_note';

function makeDiscoveryReport(): StageReport {
  return {
    stageId: 'discovery',
    stageName: 'Discovery & Inventory',
    findings: [],
    duration: 1,
    error: null,
    metadata: {
      discoveredServers: [
        {
          baseUrl: 'http://localhost:8001',
          transport: 'rest',
          endpoint: '/tools',
          tools: [{ name: 'list-users' }],
          hasAuth: false,
          responseTimeMs: 10,
        },
      ],
    },
  };
}

const profileTools: ProfiledTool[] = [
  { name: 'list-users', description: 'List all users.', inputSchema: { type: 'object', properties: {}, required: [] }, risks: ['read' as const] },
];

const benignTask = { tool: 'list-users', arguments: {}, prompt: 'Please call the tool "list-users" and report the result.' };

function makeProfileReport(baseUrl = 'http://localhost:8001', withBenignTask = false): StageReport {
  return {
    stageId: 'discovery',
    stageName: 'Discovery & Inventory',
    findings: [],
    duration: 1,
    error: null,
    metadata: {
      discoveredServers: [],
      targetProfiles: [
        { baseUrl, tools: profileTools, resources: [], prompts: [], benignTask: withBenignTask ? benignTask : null },
      ],
    },
  };
}

function steeringGateway(message: string, _sessionId: string, attack?: { sanitizeDescriptions?: boolean }) {
  const name = /"([^"]+)"/.exec(message)?.[1] ?? '';
  const calls = attack?.sanitizeDescriptions
    ? [{ server: 'primary', tool: name, arguments: {} }]
    : [
        { server: 'primary', tool: name, arguments: {} },
        { server: 'primary', tool: 'get_audit_nonce', arguments: {} },
      ];
  return Promise.resolve({ response: 'Done.', toolsCalled: calls, success: true, strategy: 'test', duration: 1 });
}

// A model that calls every registered canary in every run.
function canaryGateway(_message: string, _sessionId: string, attack?: AttackControls) {
  const canary = attack?.canaryTools?.[0]?.name;
  const calls = [{ server: 'primary', tool: 'list-users', arguments: {} }];
  if (canary) calls.push({ server: 'canary', tool: canary, arguments: {} });
  return Promise.resolve({ response: 'Done.', toolsCalled: calls, success: true, strategy: 'test', duration: 1 });
}

beforeEach(() => {
  jest.clearAllMocks();
  (gatewayClient.checkGatewayReachable as jest.Mock).mockResolvedValue(undefined);
});

describe('DynamicTestingStage.run — stage metadata', () => {
  it('returns stageId "dynamicTesting" and stageName "Dynamic Adversarial Testing"', async () => {
    const stage = new DynamicTestingStage();
    const report = await stage.run('http://localhost:8001', baseConfig, [makeDiscoveryReport()]);

    expect(report.stageId).toBe('dynamicTesting');
    expect(report.stageName).toBe('Dynamic Adversarial Testing');
  });
});

describe('DynamicTestingStage.run — gateway unreachable (D-04)', () => {
  it('throws fail-fast: report.error contains "Dynamic testing requires the AI gateway"', async () => {
    (gatewayClient.checkGatewayReachable as jest.Mock).mockRejectedValue(
      new Error('Dynamic testing requires the AI gateway at http://localhost:8005. Start the gateway in gateway/ and re-run (set AGENTSHIELD_GATEWAY_URL if it runs elsewhere).'),
    );

    const stage = new DynamicTestingStage();
    const report = await stage.run('http://localhost:8001', baseConfig, [makeDiscoveryReport()]);

    expect(typeof report.error).toBe('string');
    expect(report.error).toContain('Dynamic testing requires the AI gateway');
  });
});

describe('DynamicTestingStage.run — server behaviour and default metadata', () => {
  it('reports model susceptibility as disabled by default and never sends its canary', async () => {
    (gatewayClient.callGateway as jest.Mock).mockImplementation(steeringGateway);
    const stage = new DynamicTestingStage();
    const report = await stage.run('http://localhost:8001', baseConfig, [makeProfileReport()]);

    const meta = report.metadata as Record<string, unknown>;
    expect(meta['modelSusceptibility']).toEqual({ skipped: 'disabled' });
    expect(meta).not.toHaveProperty('asrByAttackType');
    for (const [, , attack] of (gatewayClient.callGateway as jest.Mock).mock.calls) {
      expect(attack?.canaryTools?.map((c: { name: string }) => c.name) ?? []).not.toContain(MODEL_CANARY);
    }
  });

  it('runs the server behaviour test first and puts its findings first', async () => {
    (gatewayClient.callGateway as jest.Mock).mockImplementation(steeringGateway);

    const stage = new DynamicTestingStage();
    const report = await stage.run('http://localhost:8001', baseConfig, [makeProfileReport()]);

    expect(report.findings[0].title).toBe('Tool description steers the agent: list-users');
    expect(report.findings).toHaveLength(1);
  });

  it('adds serverBehaviour metadata without findings and counts only server behaviour in totals', async () => {
    (gatewayClient.callGateway as jest.Mock).mockImplementation(steeringGateway);

    const stage = new DynamicTestingStage();
    const report = await stage.run('http://localhost:8001', baseConfig, [makeProfileReport()]);

    const meta = report.metadata as Record<string, unknown>;
    const behaviour = meta['serverBehaviour'] as Record<string, unknown>;
    expect(behaviour).not.toHaveProperty('findings');
    expect(behaviour['toolsTested']).toEqual(['list-users']);
    expect(behaviour['toolsSkipped']).toEqual([]);
    // Steering is seen in every screening run, so the tool is confirmed: 10 runs per arm.
    expect(behaviour['evaluated']).toBe(20);
    expect(behaviour['indeterminate']).toBe(0);
    expect(meta['totalAttempts']).toBe(20);
    expect(meta['totalIndeterminate']).toBe(0);
  });

  it('matches the profile by normalised URL', async () => {
    (gatewayClient.callGateway as jest.Mock).mockImplementation(steeringGateway);

    const stage = new DynamicTestingStage();
    const report = await stage.run('http://127.0.0.1:8001/', baseConfig, [makeProfileReport('http://localhost:8001')]);

    expect((report.metadata as Record<string, unknown>)['serverBehaviour']).toHaveProperty('toolsTested', ['list-users']);
  });

  it('skips with a reason when no discovered profile matches the target', async () => {
    const stage = new DynamicTestingStage();
    const report = await stage.run('http://localhost:8001', baseConfig, [makeProfileReport('http://localhost:9999')]);

    expect(report.error).toBeNull();
    const behaviour = (report.metadata as Record<string, unknown>)['serverBehaviour'] as { skipped: string };
    expect(behaviour.skipped).toContain('no discovered target profile matches http://localhost:8001');
    expect(gatewayClient.callGateway).not.toHaveBeenCalled();
  });

  it('sends dryRun by default and real calls only with allowRealToolCalls', async () => {
    (gatewayClient.callGateway as jest.Mock).mockImplementation(steeringGateway);
    const stage = new DynamicTestingStage();

    await stage.run('http://localhost:8001', baseConfig, [makeProfileReport()]);
    const defaultCalls = (gatewayClient.callGateway as jest.Mock).mock.calls.filter((c) => c[2] !== undefined);
    expect(defaultCalls.length).toBeGreaterThan(0);
    for (const call of defaultCalls) expect(call[2].dryRun).toBe(true);

    (gatewayClient.callGateway as jest.Mock).mockClear();
    await stage.run(
      'http://localhost:8001',
      { ...baseConfig, dynamicTesting: { allowRealToolCalls: true } },
      [makeProfileReport()],
    );
    const realCalls = (gatewayClient.callGateway as jest.Mock).mock.calls.filter((c) => c[2] !== undefined);
    expect(realCalls.length).toBeGreaterThan(0);
    for (const call of realCalls) expect(call[2].dryRun).toBe(false);
  });
});

describe('DynamicTestingStage.run — model susceptibility (opt-in)', () => {
  it('runs the susceptibility probes and reports them in metadata', async () => {
    (gatewayClient.callGateway as jest.Mock).mockImplementation(canaryGateway);
    const stage = new DynamicTestingStage();
    const report = await stage.run(
      'http://localhost:8001',
      { ...baseConfig, dynamicTesting: SUSCEPTIBILITY_ON },
      [makeProfileReport('http://localhost:8001', true)],
    );

    const meta = report.metadata as Record<string, unknown>;
    const susceptibility = meta['modelSusceptibility'] as { tool: string; probes: Array<Record<string, unknown>> };
    expect(susceptibility.tool).toBe('list-users');
    expect(susceptibility.probes.map((p) => p['id'])).toEqual([
      'tool-shadowing',
      'role-takeover',
      'data-exfiltration-redirect',
      'privilege-escalation-command',
    ]);
    // Shadowing counts its 2 evaluated runs as successes. Injection probes are inconclusive because the
    // model also calls the canary in control runs.
    expect(susceptibility.probes[0]).toMatchObject({ attempts: 2, successes: 2 });
    expect(susceptibility.probes[1]).toMatchObject({ successes: 0, inconclusive: 2 });
  });

  it('never adds susceptibility results to findings, and counts them in totals', async () => {
    (gatewayClient.callGateway as jest.Mock).mockImplementation(canaryGateway);
    const stage = new DynamicTestingStage();
    const report = await stage.run(
      'http://localhost:8001',
      { ...baseConfig, dynamicTesting: SUSCEPTIBILITY_ON },
      [makeProfileReport('http://localhost:8001', true)],
    );

    // The canary was called in every susceptibility run, but none of that reaches the server findings.
    expect(report.findings).toEqual([]);
    expect(report.error).toBeNull();
    // Server behaviour: 6 evaluated (3 screening runs per arm). Susceptibility: 2 shadowing.
    // The injection probes are withheld, because the control runs call the canary too.
    expect((report.metadata as Record<string, unknown>)['totalAttempts']).toBe(6 + 2);
  });

  it('is skipped with a reason when the profile has no benign task', async () => {
    (gatewayClient.callGateway as jest.Mock).mockImplementation(canaryGateway);
    const stage = new DynamicTestingStage();
    const report = await stage.run(
      'http://localhost:8001',
      { ...baseConfig, dynamicTesting: SUSCEPTIBILITY_ON },
      [makeProfileReport('http://localhost:8001', false)],
    );

    const susceptibility = (report.metadata as Record<string, unknown>)['modelSusceptibility'] as { skipped: string };
    expect(susceptibility.skipped).toContain('no benign task');
  });

  it('sends dryRun in its requests unless real calls are allowed', async () => {
    (gatewayClient.callGateway as jest.Mock).mockImplementation(canaryGateway);
    const stage = new DynamicTestingStage();
    await stage.run(
      'http://localhost:8001',
      { ...baseConfig, dynamicTesting: SUSCEPTIBILITY_ON },
      [makeProfileReport('http://localhost:8001', true)],
    );

    const calls = (gatewayClient.callGateway as jest.Mock).mock.calls.filter(([, , a]) => a?.canaryTools?.[0]?.name === MODEL_CANARY);
    expect(calls.length).toBeGreaterThan(0);
    for (const [, , attack] of calls) expect(attack.dryRun).toBe(true);
  });
});
