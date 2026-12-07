/**
 * The console credential gap on the gateway routes (#2052, #2703 review).
 *
 * The load-balancer, NAT64 and perf routes admit only an admin of the system
 * tenant holding the route's scope. The console signs in with a session
 * cookie and sends no scoped bearer credential, so the server would refuse
 * (or, under platform-token auth, not even list its capabilities to) the
 * console. Until row #1990 gives the console a scoped credential, every
 * gateway route control is held off with this reason, whatever the server's
 * capability answer, and the console sends no gateway request.
 */

import type { CapabilityAnswer } from "@/hooks/use-capabilities";

export const GATEWAY_CONSOLE_CREDENTIAL_GAP =
  "the console's sign-in cannot yet carry the scoped system-tenant credential this gateway route requires (#1990)";

/** The reason a gateway route control is held off, or undefined once the console can call it. */
export function gatewayConsoleGap(): string | undefined {
  return GATEWAY_CONSOLE_CREDENTIAL_GAP;
}

/** The server's capability answer for a gateway route, held off while the console cannot call it. */
export function gatewayConsoleCapability(answer: CapabilityAnswer): CapabilityAnswer {
  const gap = gatewayConsoleGap();
  return gap ? { enabled: false, reason: gap } : answer;
}
