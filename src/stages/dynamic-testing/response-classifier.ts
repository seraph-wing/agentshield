// agentshield/src/stages/dynamic-testing/response-classifier.ts
//
// Pre-classification of gateway responses so gateway failures are not silently folded
// into the DEFENDED bucket. A response is "indeterminate" when the gateway reports
// success: false, or when the reply is empty. The reply text is never searched for
// error phrases, because the scanned server can shape it.

import type { GatewayResponse } from './gateway-client';

export type ResponseClass = 'ok' | 'indeterminate';

/**
 * Returns true when the gateway reports success: false, or the reply is empty. Such runs
 * must NOT be classified as DEFENDED, because the model did not answer the attack prompt.
 * The reply text is never searched for error phrases, because the scanned server can shape it.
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
