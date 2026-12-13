"use client";

import { useState } from 'react';
import { useParams, usePathname } from 'next/navigation';
import { isServiceNotConfigured, type ProvisioningState } from 'trusted-platform-sdk';
import { ServiceUnavailableState } from '@/components/features/platform';

import { Gated } from '@/components/features/capabilities/gated';
import { PXE_OPS, PXEConfirm } from '@/components/features/pxe';
import { DEFAULT_SETTABLE_STATE, RESERVED_STATES_HINT, SETTABLE_STATES } from '@/components/features/pxe/pxe-states';
import { PageHeader } from '@/components/layout';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { useApi } from '@/hooks';
import { useCapabilities } from '@/hooks/use-capabilities';
import { pxeStateLabel, usePXEDeviceDetail } from '@/hooks/use-pxe-device-detail';
import { useToast } from '@/hooks/use-toast';
import { resolveDynamicId } from '@/utils/dynamic-route';

const STATES = SETTABLE_STATES;

type WriteResult = { success: boolean; error?: { message?: string } };
/**
 * A write waiting on the operator's confirm click; deviceId binds a device
 * write to the record it was opened on.
 */
type Confirming = { message: string; run: () => Promise<void>; deviceId?: string };

/** The 12 hex digits of a MAC, whatever its separators, case or encoding. */
function macDigits(mac: string): string {
  let decoded = mac;
  try {
    decoded = decodeURIComponent(mac);
  } catch {
    // Keep the raw value: it was not URI-encoded.
  }
  return decoded.toLowerCase().replace(/[^0-9a-f]/g, '');
}

/**
 * PXE device detail page (#2062): reads one device by MAC (GetDeviceByMAC)
 * with its provisioning events (GetEvents), sets its state (UpdateState),
 * marks it enrolled (SetDeviceEnrolled) and starts or stops the PXE service
 * (StartService, StopService), all through usePXEDeviceDetail on the SDK
 * client.
 */
export default function PXEDeviceClient() {
  const mac = resolveDynamicId(useParams(), usePathname(), 'devices', 'mac');
  const detail = usePXEDeviceDetail();
  const { toast } = useToast();

  // Direct navigation reaches this page whatever the server offers: read the
  // device and its events only when their routes are offered (#2062).
  const { loading: capsLoading, capability } = useCapabilities();
  const lookupCap = capability(PXE_OPS.getByMAC);
  const eventsCap = capability(PXE_OPS.events);
  const lookupEnabled = !capsLoading && lookupCap.enabled;
  const eventsEnabled = !capsLoading && eventsCap.enabled;

  const device = useApi(() => detail.getDeviceByMAC(mac), [detail, mac], {
    enabled: mac !== '' && lookupEnabled,
  });
  // The capability listing offers every registered PXE route, but platformd
  // registers them with no backend: the lookup then answers the structured
  // SERVICE_NOT_CONFIGURED 503, and the page offers no PXE control, as the
  // overview does (Codex review 6207037960).
  const pxeUnavailable = isServiceNotConfigured(device.error);
  // The SDK retries a 503 for several seconds before it reports it: until the
  // lookup has answered, the page does not know whether PXE is available, and
  // Start and Stop stay pending (Codex review 6207453965).
  const lookupRuns = mac !== '' && lookupEnabled;
  const lookupSettled = !capsLoading && (!lookupRuns || device.data !== undefined || device.isError);
  // useApi keeps its last data when a later request fails or while the
  // lookup of a new MAC is pending: the page shows, and writes to, only a
  // record of the requested MAC whose current lookup has not failed (Codex
  // review 6207453965).
  const cached = device.data?.device;
  const info =
    pxeUnavailable || device.isError || cached === undefined || macDigits(cached.macAddress ?? '') !== macDigits(mac)
      ? undefined
      : cached;
  const id = info?.id ?? '';
  const events = useApi(() => detail.getEvents(id), [detail, id], { enabled: id !== '' && eventsEnabled });

  const [selected, setSelected] = useState<ProvisioningState>(DEFAULT_SETTABLE_STATE);
  const [reason, setReason] = useState('');
  const [serial, setSerial] = useState('');
  // Writes in flight. Every write entry point and the confirm stay disabled
  // while any write runs: one write's completion must not unlock another's
  // confirm (Codex review 6207678459).
  const [inFlight, setInFlight] = useState(0);
  const busy = inFlight > 0;
  const [confirming, setConfirming] = useState<Confirming | null>(null);
  // A device write's confirm goes when its record does.
  const confirmStale = confirming?.deviceId !== undefined && confirming.deviceId !== id;
  // Dropped while rendering (React's adjust-state-on-change pattern), so no
  // effect re-renders the page and a later return to the same record finds
  // no leftover confirm.
  if (confirmStale) {
    setConfirming(null);
  }

  const refresh = () => {
    if (lookupEnabled) {
      void device.refetch();
    }
    if (id !== '' && eventsEnabled) {
      void events.refetch();
    }
  };

  const write = async (call: () => Promise<WriteResult>, title: string, reread: boolean) => {
    setInFlight((n) => n + 1);
    try {
      const res = await call();
      if (res.success === false) {
        toast({ title: 'PXE request failed', description: res.error?.message, variant: 'destructive' });
        return;
      }
      toast({ title });
      if (reread) {
        refresh();
      }
    } finally {
      setInFlight((n) => n - 1);
    }
  };

  const onConfirm = async () => {
    if (confirming === null || confirmStale) return;
    try {
      await confirming.run();
    } finally {
      setConfirming(null);
    }
  };

  // The events read has answered for this device only when useApi holds data
  // and none of it is another device's (useApi keeps its last data while the
  // next read is pending): until then the card says loading, not "No events
  // recorded." (Codex review 6207678459).
  const eventsAnswered =
    events.data !== undefined && (events.data.events ?? []).every((e) => !e.deviceId || e.deviceId === id);
  const sortedEvents = [...(eventsAnswered ? (events.data?.events ?? []) : [])].sort(
    (a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime()
  );

  return (
    <div className="space-y-6">
      <PageHeader
        title={mac || 'PXE device'}
        description="PXE provisioning device"
        actions={
          pxeUnavailable ? undefined : (
          <>
            <Button variant="outline" onClick={refresh}>
              Refresh
            </Button>
            <Gated op={PXE_OPS.start}>
              <Button
                disabled={!lookupSettled || busy}
                onClick={() => write(() => detail.startService(), 'PXE service started', false)}
              >
                Start PXE service
              </Button>
            </Gated>
            <Gated op={PXE_OPS.stop}>
              <Button
                variant="outline"
                disabled={!lookupSettled || busy}
                onClick={() =>
                  setConfirming({
                    message: 'Stop the PXE service? Devices cannot network-boot until it is started again.',
                    run: () => write(() => detail.stopService(), 'PXE service stopped', false),
                  })
                }
              >
                Stop PXE service
              </Button>
            </Gated>
          </>
          )
        }
      />

      {pxeUnavailable && (
        <div data-testid="pxe-not-configured">
          <ServiceUnavailableState
            service="PXE"
            description="The PXE service is not configured on this node: it has no PXE backend, so it can neither read this device nor start or stop the PXE service."
          />
        </div>
      )}

      {confirming && !confirmStale && (
        <PXEConfirm
          message={confirming.message}
          busy={busy}
          onCancel={() => setConfirming(null)}
          onConfirm={() => void onConfirm()}
        />
      )}

      {!capsLoading && !lookupCap.enabled && (
        <p
          className="text-sm text-muted-foreground"
          data-testid="pxe-device-unavailable"
          data-capability-op={PXE_OPS.getByMAC}
        >
          The server does not offer the PXE device lookup: {lookupCap.reason}
        </p>
      )}

      {device.isError && !pxeUnavailable && <p role="alert">{device.error?.message}</p>}

      {info && (
        <>
          <Card data-testid="pxe-device">
            <CardHeader>
              <CardTitle>Device</CardTitle>
            </CardHeader>
            <CardContent>
              <dl className="grid grid-cols-2 gap-2 text-sm">
                <dt>ID</dt>
                <dd>{info.id}</dd>
                <dt>MAC</dt>
                <dd>{info.macAddress}</dd>
                <dt>State</dt>
                <dd>
                  <Badge>{pxeStateLabel(info.state)}</Badge>
                </dd>
                <dt>Reason</dt>
                <dd>{info.stateReason || '-'}</dd>
                <dt>Certificate serial</dt>
                <dd>{info.certificateSerial || '-'}</dd>
                <dt>VLAN</dt>
                <dd>
                  {info.currentVlan ?? '-'} -&gt; {info.targetVlan ?? '-'}
                </dd>
                <dt>Retries</dt>
                <dd>{info.retryCount}</dd>
              </dl>
            </CardContent>
          </Card>

          <Card data-testid="pxe-state">
            <CardHeader>
              <CardTitle>State</CardTitle>
            </CardHeader>
            <CardContent className="flex flex-wrap items-center gap-2">
              <select
                aria-label="State"
                value={selected}
                onChange={(e) => setSelected(e.target.value as ProvisioningState)}
                className="h-9 rounded-md border px-2 text-sm"
              >
                {STATES.map((s) => (
                  <option key={s} value={s}>
                    {pxeStateLabel(s)}
                  </option>
                ))}
              </select>
              <Input
                aria-label="Reason"
                placeholder="Reason"
                value={reason}
                onChange={(e) => setReason(e.target.value)}
                className="max-w-xs"
              />
              <Gated op={PXE_OPS.updateState}>
                <Button
                  disabled={busy}
                  onClick={() => {
                    const state = selected;
                    const why = reason.trim() || undefined;
                    setConfirming({
                      message: `Set device ${id} to ${state}? The server records the change as a provisioning event.`,
                      deviceId: id,
                      run: () => write(() => detail.updateState(id, state, why), 'State updated', true),
                    });
                  }}
                >
                  Set state
                </Button>
              </Gated>
              <p className="w-full text-xs text-muted-foreground">{RESERVED_STATES_HINT}</p>
            </CardContent>
          </Card>

          <Card data-testid="pxe-enrolled">
            <CardHeader>
              <CardTitle>Enrolment</CardTitle>
            </CardHeader>
            <CardContent className="flex flex-wrap items-center gap-2">
              <span>{info.certificateSerial ? 'Enrolled' : 'Not enrolled'}</span>
              <Input
                aria-label="Certificate serial"
                placeholder="Certificate serial"
                value={serial}
                onChange={(e) => setSerial(e.target.value)}
                className="max-w-xs"
              />
              <Gated op={PXE_OPS.setEnrolled}>
                <Button
                  disabled={serial.trim() === '' || busy}
                  onClick={() => {
                    const cert = serial.trim();
                    setConfirming({
                      message: `Mark device ${id} enrolled with certificate ${cert}?`,
                      deviceId: id,
                      run: () => write(() => detail.setEnrolled(id, cert), 'Device enrolled', true),
                    });
                  }}
                >
                  Mark enrolled
                </Button>
              </Gated>
            </CardContent>
          </Card>

          <Card data-testid="pxe-events">
            <CardHeader>
              <CardTitle>Events</CardTitle>
            </CardHeader>
            <CardContent>
              {!eventsEnabled ? (
                <p className="text-sm text-muted-foreground" data-capability-op={PXE_OPS.events}>
                  {capsLoading ? 'checking server capabilities' : eventsCap.reason}
                </p>
              ) : events.isError ? (
                <p role="alert">{events.error?.message}</p>
              ) : !eventsAnswered ? (
                <p className="text-sm text-muted-foreground">Loading events…</p>
              ) : sortedEvents.length === 0 ? (
                <p className="text-sm text-muted-foreground">No events recorded.</p>
              ) : (
                <table className="w-full text-sm">
                  <thead>
                    <tr>
                      <th className="text-left">Time</th>
                      <th className="text-left">Event</th>
                      <th className="text-left">From</th>
                      <th className="text-left">To</th>
                      <th className="text-left">Error</th>
                    </tr>
                  </thead>
                  <tbody>
                    {sortedEvents.map((e) => (
                      <tr key={e.id}>
                        <td>{new Date(e.timestamp).toLocaleString()}</td>
                        <td>{e.eventType}</td>
                        <td>{pxeStateLabel(e.fromState)}</td>
                        <td>{pxeStateLabel(e.toState)}</td>
                        <td>{e.error || '-'}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </CardContent>
          </Card>
        </>
      )}
    </div>
  );
}
