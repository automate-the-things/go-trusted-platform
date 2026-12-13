import { describe, expect, it } from 'vitest';
import { DEFAULT_SETTABLE_STATE, RESERVED_STATE_ACTIONS, SETTABLE_STATES } from './pxe-states';

describe('PXE settable states (#2062)', () => {
  it('offers no state UpdateDeviceState reserves (pkg/compute/pxe reservedStateOperations)', () => {
    for (const reserved of ['DISCOVERED', 'ENROLLED', 'AUTHORIZED', 'QUARANTINED']) {
      expect(SETTABLE_STATES).not.toContain(reserved);
      expect(RESERVED_STATE_ACTIONS[reserved as keyof typeof RESERVED_STATE_ACTIONS]).toBeTruthy();
    }
  });

  it('defaults to a settable state', () => {
    expect(SETTABLE_STATES).toContain(DEFAULT_SETTABLE_STATE);
  });

  it('keeps the legal targets', () => {
    expect(SETTABLE_STATES).toEqual([
      'BOOTING',
      'INSTALLING',
      'INSTALL_COMPLETE',
      'ENROLLING',
      'AUTHORIZING',
      'FAILED',
    ]);
  });

  it('sends quarantine only through the reason-bearing Quarantine action', () => {
    expect(SETTABLE_STATES).not.toContain('QUARANTINED');
    expect(RESERVED_STATE_ACTIONS.QUARANTINED).toBe('Quarantine');
  });
});
