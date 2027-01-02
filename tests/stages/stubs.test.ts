import { DiscoveryStage } from '../../src/stages/discovery';
import { StaticAnalysisStage } from '../../src/stages/staticAnalysis';
import { DynamicTestingStage } from '../../src/stages/dynamicTesting';
import { RuntimeMonitoringStage } from '../../src/stages/runtimeMonitoring';
import { ReportStage } from '../../src/stages/report';
import { StageRunner } from '../../src/stages/stage.interface';
import { STAGE_IDS, AgentShieldConfig } from '../../src/types/config';

// Mock the dynamic-testing modules so DynamicTestingStage does not make live calls
jest.mock('../../src/stages/dynamic-testing/gateway-client', () => ({
  checkGatewayReachable: jest.fn().mockResolvedValue(undefined),
  callGateway: jest.fn(),
  GATEWAY_URL: 'http://localhost:8005/api/chat',
  GATEWAY_TIMEOUT_MS: 30000,
  GATEWAY_PROBE_TIMEOUT_MS: 3000,
  D04_ERROR_MESSAGE: 'Dynamic testing requires the AI gateway at http://localhost:8005. Start the gateway in gateway/ and re-run (set AGENTSHIELD_GATEWAY_URL if it runs elsewhere).',
}));

const minimalConfig: AgentShieldConfig = {
  target: 'http://localhost:8001',
  allowedServers: [],
  outputDir: './test-output',
  stages: [...STAGE_IDS],
};

const allStages: StageRunner[] = [
  new DiscoveryStage(),
  new StaticAnalysisStage(),
  new DynamicTestingStage(),
  new RuntimeMonitoringStage(),
  new ReportStage(),
];

describe('Stage stubs', () => {
  // Mock fetch globally so DiscoveryStage never makes live network probes in CI.
  // All probe attempts immediately reject — discovery returns empty findings with no error.
  //
  // NOTE: DynamicTestingStage is protected from live calls by the jest.mock() of gateway-client
  // at the top of this file. The fetch mock below does NOT prevent DynamicTestingStage from
  // making live gateway calls. Do not remove that mock under the assumption that mocking fetch
  // is sufficient for DynamicTestingStage isolation.
  beforeAll(() => {
    global.fetch = jest.fn().mockRejectedValue(new DOMException('Aborted', 'AbortError'));
  });

  afterAll(() => {
    (global.fetch as jest.Mock).mockRestore?.();
  });

  it('exposes the 5 expected stage IDs matching STAGE_IDS', () => {
    const ids = allStages.map((s) => s.id).sort();
    expect(ids).toEqual([...STAGE_IDS].sort());
  });

  it.each(allStages)('stage $name returns a valid StageReport', async (stage) => {
    const report = await stage.run('http://localhost:8001', minimalConfig);
    expect(report.stageId).toBe(stage.id);
    expect(report.stageName).toBe(stage.name);
    expect(Array.isArray(report.findings)).toBe(true);
    expect(report.error).toBeNull();
    expect(typeof report.duration).toBe('number');
  });

  it('every stage has a non-empty human-readable name', () => {
    for (const stage of allStages) {
      expect(stage.name.length).toBeGreaterThan(0);
    }
  });
});
