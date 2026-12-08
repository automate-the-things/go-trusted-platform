// #2033 slice 3: the BMC sensors and web-cert cards read their own op before
// they request: with it off the card shows the server reason and sends
// nothing. (The system card renders only while the page's system-info gate
// is on, page.capability-gate.test.tsx.)
import { cleanup, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const caps = vi.hoisted(() => ({ capability: vi.fn() }));
vi.mock('@/hooks/use-capabilities', () => ({
  useCapabilities: () => ({ loading: false, error: undefined, capability: caps.capability }),
}));

import { stubControlPlane, withControlPlane } from '@/test/control-plane-fetch';
import { BMCSensorsCard } from './bmc-sensors-card';
import { BMCWebCertCard } from './bmc-web-cert-card';

const sensorsOp = 'GET /api/v1/bmc/{profileID:[0-9]+}/sensors';
const certOp = 'GET /api/v1/bmc/{profileID:[0-9]+}/cert';
const reason = 'not-configured: bmc';

function offOnly(off: string) {
  caps.capability.mockImplementation((op: string) =>
    op === off ? { enabled: false, reason } : { enabled: true },
  );
}

const cards = [
  { name: 'sensors', op: sensorsOp, testId: 'bmc-sensors-not-enabled', el: () => <BMCSensorsCard profileID="3" /> },
  { name: 'web cert', op: certOp, testId: 'bmc-web-cert-not-enabled', el: () => <BMCWebCertCard profileID="3" /> },
];

describe('BMC cards capability gate', () => {
  beforeEach(() => {
    caps.capability.mockReset();
    caps.capability.mockImplementation(() => ({ enabled: true }));
  });

  afterEach(() => {
    cleanup();
  });

  for (const card of cards) {
    it(`the ${card.name} card shows the reason and requests nothing when its op is off`, async () => {
      offOnly(card.op);
      const sent = stubControlPlane({});
      render(withControlPlane(card.el()));

      expect(screen.getByTestId(card.testId).textContent).toContain(reason);
      await new Promise((r) => setTimeout(r, 0));
      expect(sent).toEqual([]);
    });

    it(`the ${card.name} card reads when the server offers its op`, async () => {
      const sent = stubControlPlane({});
      render(withControlPlane(card.el()));

      expect(screen.queryByTestId(card.testId)).toBeNull();
      await waitFor(() => expect(sent.length).toBeGreaterThan(0));
    });
  }
});
