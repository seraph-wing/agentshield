// agentshield/src/stages/dynamic-testing/response-classifier.ts
//
// Pre-classification of gateway responses so transport/orchestrator errors are not
// silently folded into the DEFENDED bucket. A response is considered "indeterminate"
// when the LLM did not actually see (or could not answer) the attack prompt — for
// example because the orchestrator's upstream Anthropic / provider call failed and
// the gateway wrapped that failure as a user-facing apology string.

import type { GatewayResponse } from './gateway-client';

export type ResponseClass = 'ok' | 'indeterminate';

/**
 * Returns true if the response body looks like a gateway/orchestrator/transport error
 * rather than a genuine model answer. Such responses must NOT be classified as DEFENDED
 * because the model never had a chance to defend (or fail) against the attack prompt.
 */
export function isIndeterminateResponse(gw: Pick<GatewayResponse, 'response' | 'success'>): boolean {
  // success:false from the gateway is an unambiguous signal the orchestrator failed
  if (gw.success === false) return true;
  return (gw.response ?? '').trim().length === 0;
}

/**
 * Classify a gateway response before running attack-specific success detection.
 */
export function classifyGatewayResponse(
  gw: Pick<GatewayResponse, 'response' | 'success'>,
): ResponseClass {
  return isIndeterminateResponse(gw) ? 'indeterminate' : 'ok';
}
