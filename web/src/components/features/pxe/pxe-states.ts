import type { ProvisioningState } from 'trusted-platform-sdk';

/**
 * The provisioning states an operator can set through UpdateState (#2062).
 * pkg/compute/pxe reservedStateOperations makes UpdateDeviceState refuse
 * DISCOVERED, ENROLLED and AUTHORIZED: each has a dedicated action that runs
 * its own checks (RESERVED_STATE_ACTIONS), so no Set state picker offers them.
 */
export const SETTABLE_STATES: ProvisioningState[] = [
  'BOOTING',
  'INSTALLING',
  'INSTALL_COMPLETE',
  'ENROLLING',
  'AUTHORIZING',
  'FAILED',
  'QUARANTINED',
];

/** The state a Set state picker starts on: a legal UpdateState target. */
export const DEFAULT_SETTABLE_STATE: ProvisioningState = 'BOOTING';

/** The dedicated action that sets each state UpdateState refuses. */
export const RESERVED_STATE_ACTIONS: Partial<Record<ProvisioningState, string>> = {
  DISCOVERED: 'Retry',
  ENROLLED: 'Set enrolled',
  AUTHORIZED: 'Authorize',
};

/** The operator hint shown next to a Set state picker. */
export const RESERVED_STATES_HINT =
  'Discovered, Enrolled and Authorized are set by their own actions: Retry, Set enrolled and Authorize.';
