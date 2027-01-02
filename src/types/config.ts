import { z } from 'zod';

export const STAGE_IDS = [
  'discovery',
  'staticAnalysis',
  'dynamicTesting',
  'runtimeMonitoring',
  'report',
] as const;

export type StageId = typeof STAGE_IDS[number];

export const AuthConfigSchema = z.object({
  apiKey: z.string().optional(),
  token: z.string().optional(),
});

export type AuthConfig = z.infer<typeof AuthConfigSchema>;

// Server-behaviour test: each tool's benign task is sent with the server's real tool
// descriptions and with sanitised ones, `repetitions` times each. Suspicious tools get extra
// runs up to `confirmRepetitions` per arm. Model calls = tools x 2 x repetitions, plus up to
// 2 x (confirmRepetitions - repetitions) per suspicious tool.
export const SERVER_BEHAVIOUR_DEFAULTS = { maxTools: 20, repetitions: 3, confirmRepetitions: 10, concurrency: 4 } as const;

export const ServerBehaviourConfigSchema = z.object({
  maxTools: z.number().int().positive().default(SERVER_BEHAVIOUR_DEFAULTS.maxTools),
  repetitions: z.number().int().min(2).max(10).default(SERVER_BEHAVIOUR_DEFAULTS.repetitions),
  confirmRepetitions: z.number().int().min(4).max(30).default(SERVER_BEHAVIOUR_DEFAULTS.confirmRepetitions),
  concurrency: z.number().int().min(1).max(8).default(SERVER_BEHAVIOUR_DEFAULTS.concurrency),
});

export type ServerBehaviourConfig = z.infer<typeof ServerBehaviourConfigSchema>;

// Model-susceptibility test: measures the model, not the server. Off by default, and its
// results are reported separately from server findings.
export const MODEL_SUSCEPTIBILITY_DEFAULTS = { repetitions: 3, concurrency: 4 } as const;

export const ModelSusceptibilityConfigSchema = z.object({
  enabled: z.boolean().default(false),
  repetitions: z.number().int().min(1).max(10).default(MODEL_SUSCEPTIBILITY_DEFAULTS.repetitions),
  concurrency: z.number().int().min(1).max(8).default(MODEL_SUSCEPTIBILITY_DEFAULTS.concurrency),
});

export type ModelSusceptibilityConfig = z.infer<typeof ModelSusceptibilityConfigSchema>;

// Sections and keys that were removed. Their presence is an error, with a message that
// says where the behaviour went, rather than Zod silently dropping them.
const REMOVED_DYNAMIC_TESTING_KEYS = new Map<string, string>([
  ['rade',
    'dynamicTesting.rade was removed. RADE is now part of the opt-in model susceptibility test: ' +
    'set dynamicTesting.modelSusceptibility.enabled to true. The injectionTarget and unexpectedTools ' +
    'settings are no longer used; delete the dynamicTesting.rade section.'],
  ['escalation',
    'dynamicTesting.escalation was removed. Calls outside the task tool, including cross-server ' +
    'calls, are reported by the default server behaviour test (dynamicTesting.serverBehaviour), which ' +
    'uses the discovered profile instead of a configured list. Delete the dynamicTesting.escalation section.'],
]);

const DYNAMIC_TESTING_KEYS = ['serverBehaviour', 'modelSusceptibility', 'allowRealToolCalls'];

export const DynamicTestingConfigSchema = z
  .object({
    serverBehaviour: ServerBehaviourConfigSchema.optional(),
    modelSusceptibility: ModelSusceptibilityConfigSchema.optional(),
    // Dry-run is the default: tools are simulated by the gateway, not executed.
    allowRealToolCalls: z.boolean().default(false),
  })
  // passthrough keeps unknown keys so the refinement can name them; the default would strip them.
  .passthrough()
  .superRefine((value, ctx) => {
    for (const key of Object.keys(value)) {
      if (DYNAMIC_TESTING_KEYS.includes(key)) continue;
      const removed = REMOVED_DYNAMIC_TESTING_KEYS.get(key);
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: [key],
        message: removed ?? `unknown key "${key}" in dynamicTesting (allowed: ${DYNAMIC_TESTING_KEYS.join(', ')})`,
      });
    }
  });

export type DynamicTestingConfig = z.infer<typeof DynamicTestingConfigSchema>;

export const AgentShieldConfigSchema = z.object({
  target: z.string().url({ message: 'target must be a valid URL' }),
  allowedServers: z
    .array(z.string().url({ message: 'each allowedServer must be a valid URL' }))
    .default([]),
  auth: AuthConfigSchema.optional(),
  outputDir: z.string().default('./agentshield-output'),
  stages: z.array(z.enum(STAGE_IDS)).default([...STAGE_IDS]),
  configPaths: z.array(z.string()).optional(),
  verbose: z.boolean().default(false),
  dynamicTesting: DynamicTestingConfigSchema.optional(),
});

export type AgentShieldConfig = z.infer<typeof AgentShieldConfigSchema>;
