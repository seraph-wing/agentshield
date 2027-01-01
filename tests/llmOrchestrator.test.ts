// mcp-ai-gateway/tests/llmOrchestrator.test.ts
//
// Covers modelSupportsEffort in isolation. The full runChatTurn loop talks directly to the
// Anthropic SDK and a real McpClientManager with no injection seam, so it isn't unit-tested
// here (see README/tickets for wiring that up); this at least locks down the specific
// model-gating bug (effort sent unconditionally, rejected with a 400 by non-5-family models).

import { describe, it, expect } from 'vitest';
import { modelSupportsEffort } from '../src/llmOrchestrator.js';

describe('modelSupportsEffort', () => {
  it('returns true for the Claude 5 family', () => {
    expect(modelSupportsEffort('claude-opus-5')).toBe(true);
    expect(modelSupportsEffort('claude-sonnet-5')).toBe(true);
    expect(modelSupportsEffort('claude-fable-5')).toBe(true);
  });

  it('returns true for a dated Claude 5 family snapshot id', () => {
    expect(modelSupportsEffort('claude-sonnet-5-20251101')).toBe(true);
  });

  it('returns false for Haiku 4.5 (the model that triggered this bug)', () => {
    expect(modelSupportsEffort('claude-haiku-4-5-20251001')).toBe(false);
    expect(modelSupportsEffort('claude-haiku-4.5')).toBe(false);
  });

  it('returns false for older model families', () => {
    expect(modelSupportsEffort('claude-opus-4-1-20250805')).toBe(false);
    expect(modelSupportsEffort('claude-3-5-sonnet-20241022')).toBe(false);
  });

  it('does not match a family name embedded mid-string (anchored at the start)', () => {
    expect(modelSupportsEffort('not-claude-opus-5')).toBe(false);
  });
});
