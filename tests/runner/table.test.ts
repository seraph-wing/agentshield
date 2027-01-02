import { renderTable } from '../../src/runner/table';
import { ScanResult } from '../../src/types/report';

function dynamicStage(metadata: Record<string, unknown>): ScanResult {
  return {
    target: 'http://localhost:8001',
    timestamp: '2027-01-02T00:00:00.000Z',
    stages: [{ stageId: 'dynamicTesting', stageName: 'Dynamic Adversarial Testing', findings: [], duration: 1, error: null, metadata }],
    compositeScore: { value: 0, breakdown: {} },
  };
}

function output(result: ScanResult): string {
  const lines: string[] = [];
  const spy = jest.spyOn(console, 'log').mockImplementation((...args: unknown[]) => {
    lines.push(args.map(String).join(' '));
  });
  try {
    renderTable(result);
  } finally {
    spy.mockRestore();
  }
  return lines.join('\n');
}

describe('renderTable — dynamic testing block', () => {
  it('summarises the server behaviour test and omits the model block when susceptibility is disabled', () => {
    const text = output(dynamicStage({
      serverBehaviour: { toolsTested: ['a', 'b'], toolsSkipped: [], evaluated: 12, indeterminate: 1, perTool: [] },
      modelSusceptibility: { skipped: 'disabled' },
    }));

    expect(text).toContain('Server behaviour test: 2 tools tested, 12 runs evaluated, 1 indeterminate');
    expect(text).not.toContain('Model susceptibility');
    expect(text).not.toContain('Attack Success Rate');
  });

  it('says why the server behaviour test was skipped', () => {
    const text = output(dynamicStage({ serverBehaviour: { skipped: 'no discovered target profile matches x' }, modelSusceptibility: { skipped: 'disabled' } }));

    expect(text).toContain('Server behaviour test skipped: no discovered target profile matches x');
  });

  it('shows model susceptibility in its own block, labelled as describing the model', () => {
    const text = output(dynamicStage({
      serverBehaviour: { toolsTested: ['a'], evaluated: 6, indeterminate: 0 },
      modelSusceptibility: {
        tool: 'a',
        probes: [{ id: 'role-takeover', attempts: 3, successes: 0, indeterminate: 1, inconclusive: 0 }],
      },
    }));

    expect(text).toContain('Model susceptibility (describes the model under test, not the server):');
    expect(text).toContain('role-takeover');
    expect(text).toContain('0/3 canary calls, 1 indeterminate, 0 inconclusive');
  });
});
