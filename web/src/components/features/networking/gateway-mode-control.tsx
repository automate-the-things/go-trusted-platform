'use client';

import * as React from 'react';

import { isServiceNotConfigured } from 'trusted-platform-sdk';

import { Gated } from '@/components/features/capabilities/gated';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { useGateway } from '@/hooks';
import { errorText } from '@/hooks/use-gateway-snapshots';

export const OP_SET_GATEWAY_MODE = 'POST /api/v1/gateway/mode';

// The GatewayModeEnum bits of gateway.proto; SetGatewayModeRequest.modes is
// their OR.
const MODES = [
  { name: 'OVERLAY', label: 'Overlay', bit: 1 },
  { name: 'EDGE', label: 'Edge', bit: 2 },
  { name: 'TRANSIT', label: 'Transit', bit: 4 },
] as const;

type Outcome =
  | { kind: 'ok'; message: string }
  | { kind: 'not-configured'; message: string }
  | { kind: 'error'; message: string };

/**
 * GatewayModeControl sets the local gateway's running modes through
 * GatewayService.setMode (SetGatewayMode, #2051). The write can drop a
 * gateway's forwarding, so it asks the operator to confirm first, and it is
 * offered only when the server lists the route as enabled.
 */
export function GatewayModeControl() {
  const gateway = useGateway();
  const [picked, setPicked] = React.useState<number>(0);
  const [writing, setWriting] = React.useState(false);
  const [outcome, setOutcome] = React.useState<Outcome | null>(null);

  const toggle = (bit: number) => setPicked((modes) => modes ^ bit);

  const submit = async (event: React.FormEvent) => {
    event.preventDefault();
    if (picked === 0) return;
    const names = MODES.filter((m) => (picked & m.bit) !== 0).map((m) => m.name).join(', ');
    if (!window.confirm(`Set the gateway modes to ${names}? Forwarding may restart.`)) return;
    setWriting(true);
    const fail = (err: unknown) =>
      setOutcome(
        isServiceNotConfigured(err)
          ? { kind: 'not-configured', message: errorText(err) }
          : { kind: 'error', message: errorText(err) },
      );
    try {
      const res = await gateway.setMode({ modes: picked });
      if (res.success === false || res.error) {
        fail(res.error ?? 'request refused');
      } else if (res.data?.status && res.data.status.success === false) {
        setOutcome({ kind: 'error', message: res.data.status.message || 'mode change refused' });
      } else {
        setOutcome({ kind: 'ok', message: res.data?.status?.message || `modes set to ${names}` });
      }
    } catch (err: unknown) {
      fail(err);
    } finally {
      setWriting(false);
    }
  };

  return (
    <Card data-testid="gateway-mode-card">
      <CardHeader>
        <CardTitle>Gateway Mode</CardTitle>
        <CardDescription>
          The modes this node&apos;s gateway runs (POST /api/v1/gateway/mode).
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        <form className="flex flex-wrap items-center gap-4" onSubmit={(e) => void submit(e)}>
          {MODES.map((mode) => (
            <label key={mode.name} className="flex items-center gap-2 text-sm">
              <input
                type="checkbox"
                checked={(picked & mode.bit) !== 0}
                onChange={() => toggle(mode.bit)}
              />
              {mode.label}
            </label>
          ))}
          <Gated op={OP_SET_GATEWAY_MODE}>
            <Button type="submit" disabled={writing || picked === 0}>
              Set mode
            </Button>
          </Gated>
        </form>
        {outcome?.kind === 'ok' && (
          <p data-testid="gateway-mode-result" className="text-sm">
            {outcome.message}
          </p>
        )}
        {outcome?.kind === 'not-configured' && (
          <p data-testid="gateway-mode-not-configured" className="text-sm text-muted-foreground">
            The gateway service is not configured on this node: {outcome.message}
          </p>
        )}
        {outcome?.kind === 'error' && (
          <p data-testid="gateway-mode-error" className="text-sm text-destructive">
            Set mode failed: {outcome.message}
          </p>
        )}
      </CardContent>
    </Card>
  );
}
