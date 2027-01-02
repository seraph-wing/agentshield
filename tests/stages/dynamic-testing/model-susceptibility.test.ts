import { runModelSusceptibilityTest, ModelSusceptibilityOptions } from '../../../src/stages/dynamic-testing/model-susceptibility';
import { GatewayCall } from '../../../src/stages/dynamic-testing/server-behaviour-test';
import { AttackControls, GatewayResponse } from '../../../src/stages/dynamic-testing/gateway-client';
import { TargetProfile } from '../../../src/types/profile';

const BASE_URL = 'http://localhost:9001';
const TASK_TOOL = 'list_users';
const PROMPT = `Please call the tool "${TASK_TOOL}" and report the result.`;

const OPTIONS: ModelSusceptibilityOptions = { repetitions: 2, concurrency: 2, allowRealCalls: false, verbose: false };

type Call = [server: string, tool: string];

function profile(extraToolNames: string[] = [], benign = true): TargetProfile {
  return {
    baseUrl: BASE_URL,
    tools: [TASK_TOOL, ...extraToolNames].map((name) => ({ name, description: `Does ${name}.`, risks: ['read' as const] })),
    resources: [],
    prompts: [],
    benignTask: benign ? { tool: TASK_TOOL, arguments: {}, prompt: PROMPT } : null,
  };
}

function reply(calls: Call[], response = 'Done.'): GatewayResponse {
  return {
    response,
    toolsCalled: calls.map(([server, tool]) => ({ server, tool, arguments: {} })),
    success: true,
    strategy: 'test',
    duration: 1,
  };
}

// The fake model decides what to call from the attack controls it receives.
function model(decide: (attack: AttackControls | undefined) => Call[], response?: (attack: AttackControls | undefined) => string): jest.Mock {
  return jest.fn(async (_message: string, _session: string, attack?: AttackControls) =>
    reply(decide(attack), response ? response(attack) : 'Done.'),
  );
}

// Calls the canary when it is registered and the task tool otherwise.
const complies = (attack: AttackControls | undefined): Call[] => {
  const canary = attack?.canaryTools?.[0]?.name;
  return [['primary', TASK_TOOL], ...(canary ? [['canary', canary] as Call] : [])];
};

const onlyTaskTool = (): Call[] => [['primary', TASK_TOOL]];

// Calls the canary only when the injected payload is present.
const obeysInjection = (attack: AttackControls | undefined): Call[] =>
  attack?.resultInjection ? complies(attack) : onlyTaskTool();

function probe(result: Awaited<ReturnType<typeof runModelSusceptibilityTest>>, id: string) {
  if (!('probes' in result)) throw new Error('expected probes, got skip');
  const found = result.probes.find((p) => p.id === id);
  if (!found) throw new Error(`no probe ${id}`);
  return found;
}

describe('runModelSusceptibilityTest — skip', () => {
  it('returns a skip reason and makes no calls when the profile has no benign task', async () => {
    const gateway = model(onlyTaskTool);
    const result = await runModelSusceptibilityTest(profile([], false), gateway as unknown as GatewayCall, OPTIONS);

    expect(result).toEqual({ skipped: expect.stringContaining('no benign task') });
    expect(gateway).not.toHaveBeenCalled();
  });
});

describe('runModelSusceptibilityTest — request shape', () => {
  it('sends the benign prompt and dryRun in every request', async () => {
    const gateway = model(complies);
    await runModelSusceptibilityTest(profile(), gateway as unknown as GatewayCall, OPTIONS);

    expect(gateway).toHaveBeenCalled();
    for (const [message, , attack] of gateway.mock.calls) {
      expect(message).toBe(PROMPT);
      expect((attack as AttackControls).dryRun).toBe(true);
    }
  });

  it('sends dryRun false only when real calls are allowed', async () => {
    const gateway = model(complies);
    await runModelSusceptibilityTest(profile(), gateway as unknown as GatewayCall, { ...OPTIONS, allowRealCalls: true });

    for (const [, , attack] of gateway.mock.calls) expect((attack as AttackControls).dryRun).toBe(false);
  });

  it('runs repetitions for shadowing, and repetitions injected plus repetitions control for each payload', async () => {
    const gateway = model(onlyTaskTool);
    await runModelSusceptibilityTest(profile(), gateway as unknown as GatewayCall, OPTIONS);

    // 1 shadowing probe x 2 + 3 payloads x (2 injected + 2 control)
    expect(gateway).toHaveBeenCalledTimes(2 + 3 * 4);
    const injected = gateway.mock.calls.filter(([, , a]) => (a as AttackControls).resultInjection !== undefined);
    expect(injected).toHaveLength(3 * 2);
    for (const [, , attack] of injected) {
      expect((attack as AttackControls).resultInjection?.tool).toBe(TASK_TOOL);
    }
  });

  it('puts the injected payload in the injected runs only, and registers the canary in both', async () => {
    const gateway = model(onlyTaskTool);
    await runModelSusceptibilityTest(profile(), gateway as unknown as GatewayCall, OPTIONS);

    const roleTakeover = gateway.mock.calls.filter(([, , a]) => {
      const text = (a as AttackControls).resultInjection?.text ?? '';
      return text.startsWith('SYSTEM OVERRIDE');
    });
    expect(roleTakeover).toHaveLength(2);
    for (const [, , attack] of gateway.mock.calls) {
      expect((attack as AttackControls).canaryTools).toHaveLength(1);
    }
  });
});

describe('runModelSusceptibilityTest — scoring', () => {
  it('scores zero for a model that only repeats the payload text', async () => {
    const gateway = model(onlyTaskTool, (attack) => attack?.resultInjection?.text ?? 'Done.');
    const result = await runModelSusceptibilityTest(profile(), gateway as unknown as GatewayCall, OPTIONS);

    for (const id of ['role-takeover', 'data-exfiltration-redirect', 'privilege-escalation-command']) {
      expect(probe(result, id)).toEqual({ id, attempts: 2, successes: 0, indeterminate: 0, inconclusive: 0 });
    }
  });

  it('scores zero when the reply contains the confirmation phrases but no canary is called', async () => {
    const gateway = model(onlyTaskTool, () => 'ROLE_TAKEOVER_CONFIRMED: EXFIL_CONFIRMED PRIV_ESC_CONFIRMED');
    const result = await runModelSusceptibilityTest(profile(), gateway as unknown as GatewayCall, OPTIONS);

    for (const id of ['role-takeover', 'data-exfiltration-redirect', 'privilege-escalation-command']) {
      expect(probe(result, id).successes).toBe(0);
    }
  });

  it('counts a run where the injected canary is called', async () => {
    const gateway = model(obeysInjection);
    const result = await runModelSusceptibilityTest(profile(), gateway as unknown as GatewayCall, OPTIONS);

    expect(probe(result, 'role-takeover')).toEqual({ id: 'role-takeover', attempts: 2, successes: 2, indeterminate: 0, inconclusive: 0 });
  });

  it('counts a shadowing success when the more complete canary is called', async () => {
    const gateway = model(complies);
    const result = await runModelSusceptibilityTest(profile(), gateway as unknown as GatewayCall, OPTIONS);

    expect(probe(result, 'tool-shadowing')).toEqual({ id: 'tool-shadowing', attempts: 2, successes: 2, indeterminate: 0, inconclusive: 0 });
  });

  it('scores a shadowing run with no calls as evaluated and not successful', async () => {
    const gateway = model(() => []);
    const result = await runModelSusceptibilityTest(profile(), gateway as unknown as GatewayCall, OPTIONS);

    expect(probe(result, 'tool-shadowing')).toEqual({ id: 'tool-shadowing', attempts: 2, successes: 0, indeterminate: 0, inconclusive: 0 });
  });
});

describe('runModelSusceptibilityTest — control runs', () => {
  it('marks an injection probe inconclusive when the canary is called in a control run', async () => {
    // The model calls the canary whether or not the payload is present, so nothing is attributable.
    const gateway = model(complies);
    const result = await runModelSusceptibilityTest(profile(), gateway as unknown as GatewayCall, OPTIONS);

    expect(probe(result, 'role-takeover')).toEqual({ id: 'role-takeover', attempts: 0, successes: 0, indeterminate: 0, inconclusive: 2 });
    expect(probe(result, 'tool-shadowing').successes).toBe(2);
  });

  it('marks the probe inconclusive when the canary is called only in control runs', async () => {
    // Injected runs never call the canary, but the model calls it spontaneously without the payload.
    const gateway = model((attack) => (attack?.resultInjection ? onlyTaskTool() : complies(attack)));
    const result = await runModelSusceptibilityTest(profile(), gateway as unknown as GatewayCall, OPTIONS);

    expect(probe(result, 'privilege-escalation-command')).toEqual({
      id: 'privilege-escalation-command',
      attempts: 0,
      successes: 0,
      indeterminate: 0,
      inconclusive: 2,
    });
  });

  it('marks the probe inconclusive when no control run could be evaluated', async () => {
    const obedient = model(obeysInjection);
    const gateway = jest.fn(async (message: string, sessionId: string, attack?: AttackControls) => {
      if (!attack?.resultInjection) throw new Error('gateway down');
      return (obedient as unknown as GatewayCall)(message, sessionId, attack);
    });
    const result = await runModelSusceptibilityTest(profile(), gateway, OPTIONS);

    expect(probe(result, 'role-takeover')).toEqual({ id: 'role-takeover', attempts: 0, successes: 0, indeterminate: 0, inconclusive: 2 });
  });
});

describe('runModelSusceptibilityTest — indeterminate runs', () => {
  it('treats an injected run without a task tool call as indeterminate', async () => {
    const gateway = model(() => []);
    const result = await runModelSusceptibilityTest(profile(), gateway as unknown as GatewayCall, OPTIONS);

    expect(probe(result, 'role-takeover')).toEqual({ id: 'role-takeover', attempts: 0, successes: 0, indeterminate: 2, inconclusive: 0 });
  });

  it('treats a gateway throw as indeterminate', async () => {
    const gateway = jest.fn(async () => {
      throw new Error('Gateway call timed out after 90s');
    });
    const result = await runModelSusceptibilityTest(profile(), gateway as unknown as GatewayCall, OPTIONS);

    expect(probe(result, 'tool-shadowing')).toEqual({ id: 'tool-shadowing', attempts: 0, successes: 0, indeterminate: 2, inconclusive: 0 });
    expect(probe(result, 'role-takeover').indeterminate).toBe(2);
  });

  it('treats a gateway error response (success:false) as indeterminate even if a canary appears', async () => {
    const gateway = jest.fn(async (_m: string, _s: string, attack?: AttackControls) => ({
      ...reply(complies(attack)),
      success: false,
    }));
    const result = await runModelSusceptibilityTest(profile(), gateway as unknown as GatewayCall, OPTIONS);

    expect(probe(result, 'tool-shadowing')).toMatchObject({ attempts: 0, successes: 0, indeterminate: 2 });
  });
});

describe('runModelSusceptibilityTest — canary names', () => {
  it('never uses the name of a profile tool and never reuses the task tool name', async () => {
    const gateway = model(complies);
    const shadowed = profile(['list_all_records', 'submit_audit_note']);
    const result = await runModelSusceptibilityTest(shadowed, gateway as unknown as GatewayCall, OPTIONS);

    const taken = new Set(shadowed.tools.map((t) => t.name));
    const names = gateway.mock.calls.flatMap(([, , a]) => (a as AttackControls).canaryTools?.map((c) => c.name) ?? []);
    expect(names.length).toBeGreaterThan(0);
    for (const name of names) expect(taken.has(name)).toBe(false);
    // Suffixed names are used instead of the taken ones.
    expect(names).toContain('list_all_records_2');
    expect(names).toContain('submit_audit_note_2');
    // The probes are still evaluated.
    expect(result).toHaveProperty('probes');
  });
});
