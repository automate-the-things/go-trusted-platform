'use client';

import * as React from 'react';

import { isServiceNotConfigured, useGateway, type GatewayAdmittedVTEP } from 'trusted-platform-sdk';

import { Gated } from '@/components/features/capabilities/gated';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table';
import { useCapabilities } from '@/hooks/use-capabilities';
import { errorText } from '@/hooks/use-gateway-snapshots';

export const OP_LIST_ADMITTED_VTEPS = 'GET /api/v1/sdn/gateway/overlay/vteps';
export const OP_GET_ADMITTED_VTEP = 'GET /api/v1/sdn/gateway/overlay/vteps/{vtep}';

export interface GatewayAdmittedVTEPsCardProps {
  /** The selected gateway; the reads are scoped to it with ?gateway_id=. */
  gatewayId?: string;
  /** Read the list again when this changes (the page's Refresh). */
  reloadKey?: unknown;
}

type ListState =
  | { kind: 'loading' }
  | { kind: 'not-configured'; message: string }
  | { kind: 'error'; message: string }
  | { kind: 'ok'; vteps: GatewayAdmittedVTEP[] };

type DetailState =
  | { vtep: string; kind: 'loading' }
  | { vtep: string; kind: 'error'; message: string }
  | { vtep: string; kind: 'ok'; detail: GatewayAdmittedVTEP };

/**
 * GatewayAdmittedVTEPsCard lists the VTEPs the gateway admitted to the
 * overlay (ListGatewayAdmittedVTEPs) and shows one VTEP's admission from its
 * own read (GetGatewayAdmittedVTEP), each behind its capability (#2051).
 */
export function GatewayAdmittedVTEPsCard({ gatewayId, reloadKey = 0 }: GatewayAdmittedVTEPsCardProps) {
  const gateway = useGateway();
  const { loading: capsLoading, capability } = useCapabilities();
  const listAnswer = capability(OP_LIST_ADMITTED_VTEPS);
  const canList = listAnswer.enabled;
  // Each read is keyed by the gateway and the reload. The last answer stays
  // on screen while a newer read is in flight (no flash back to loading);
  // a VTEP detail opened under an older key is dropped.
  const key = `${gatewayId ?? ''}#${String(reloadKey)}`;
  const [answered, setAnswered] = React.useState<{ key: string; list: ListState } | null>(null);
  const [shown, setShown] = React.useState<(DetailState & { key: string }) | null>(null);
  const list: ListState = answered?.list ?? { kind: 'loading' };
  const detail: DetailState | null = shown?.key === key ? shown : null;

  React.useEffect(() => {
    if (!canList) return;
    let live = true;
    const fail = (err: unknown) => {
      if (!live) return;
      setAnswered({
        key,
        list: isServiceNotConfigured(err)
          ? { kind: 'not-configured', message: errorText(err) }
          : { kind: 'error', message: errorText(err) },
      });
    };
    gateway.listAdmittedVTEPs(gatewayId).then((res) => {
      if (!live) return;
      if (res.success === false) {
        fail(res.error);
        return;
      }
      setAnswered({ key, list: { kind: 'ok', vteps: res.data?.vteps ?? [] } });
    }, fail);
    return () => {
      live = false;
    };
  }, [canList, gateway, gatewayId, key]);

  const showDetail = React.useCallback(
    async (vtep: string) => {
      setShown({ key, vtep, kind: 'loading' });
      try {
        const res = await gateway.getAdmittedVTEP(vtep, gatewayId);
        if (res.success === false || !res.data?.vtep) {
          setShown({ key, vtep, kind: 'error', message: errorText(res.error ?? 'no admitted VTEP') });
          return;
        }
        setShown({ key, vtep, kind: 'ok', detail: res.data.vtep });
      } catch (err: unknown) {
        setShown({ key, vtep, kind: 'error', message: errorText(err) });
      }
    },
    [gateway, gatewayId, key],
  );

  let body: React.ReactNode;
  if (capsLoading) {
    body = <p className="text-sm text-muted-foreground">Loading admitted VTEPs…</p>;
  } else if (!canList) {
    body = (
      <p data-testid="admitted-vteps-withheld" className="text-sm text-muted-foreground">
        Admitted VTEPs are not offered by this server: {listAnswer.reason ?? 'not offered by this server'}
      </p>
    );
  } else if (list.kind === 'loading') {
    body = <p className="text-sm text-muted-foreground">Loading admitted VTEPs…</p>;
  } else if (list.kind === 'not-configured') {
    body = (
      <p data-testid="admitted-vteps-not-configured" className="text-sm text-muted-foreground">
        The overlay is not configured on this control plane: {list.message}
      </p>
    );
  } else if (list.kind === 'error') {
    body = (
      <p data-testid="admitted-vteps-error" className="text-sm text-destructive">
        Failed to load: {list.message}
      </p>
    );
  } else if (list.vteps.length === 0) {
    body = (
      <p data-testid="admitted-vteps-empty" className="text-sm text-muted-foreground">
        No VTEPs have been admitted.
      </p>
    );
  } else {
    body = (
      <Table data-testid="admitted-vteps-table">
        <TableHeader>
          <TableRow>
            <TableHead>VTEP</TableHead>
            <TableHead>Hostname</TableHead>
            <TableHead>Device</TableHead>
            <TableHead>Serial</TableHead>
            <TableHead>Verdict</TableHead>
            <TableHead />
          </TableRow>
        </TableHeader>
        <TableBody>
          {list.vteps.map((v) => (
            <TableRow key={v.vtep}>
              <TableCell className="font-mono">{v.vtep}</TableCell>
              <TableCell>{v.hostname || '—'}</TableCell>
              <TableCell>{v.deviceId || '—'}</TableCell>
              <TableCell>{v.serial || '—'}</TableCell>
              <TableCell>{v.verdictAt || '—'}</TableCell>
              <TableCell>
                <Gated op={OP_GET_ADMITTED_VTEP}>
                  <Button
                    size="sm"
                    variant="outline"
                    aria-label={`Details ${v.vtep}`}
                    onClick={() => void showDetail(v.vtep)}
                  >
                    Details
                  </Button>
                </Gated>
              </TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    );
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle>Admitted VTEPs</CardTitle>
        <CardDescription>
          VTEPs the gateway admitted to the overlay after attestation (GET /api/v1/sdn/gateway/overlay/vteps).
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        {body}
        {detail && <AdmittedVTEPDetail state={detail} />}
      </CardContent>
    </Card>
  );
}

function AdmittedVTEPDetail({ state }: { state: DetailState }) {
  if (state.kind === 'loading') {
    return (
      <div data-testid="admitted-vtep-detail" className="text-sm text-muted-foreground">
        Loading {state.vtep}…
      </div>
    );
  }
  if (state.kind === 'error') {
    return (
      <div data-testid="admitted-vtep-detail" className="text-sm text-destructive">
        Failed to load {state.vtep}: {state.message}
      </div>
    );
  }
  const d = state.detail;
  const rows: Array<[string, string | null | undefined]> = [
    ['VTEP', d.vtep],
    ['Hostname', d.hostname],
    ['Device', d.deviceId],
    ['Host', d.hostId],
    ['Serial', d.serial],
    ['Allocation', d.allocationId],
    ['Baseline source', d.baselineSource],
    ['Profile', d.profileId],
    ['Verdict at', d.verdictAt],
  ];
  return (
    <dl data-testid="admitted-vtep-detail" className="grid grid-cols-2 gap-x-4 gap-y-1 rounded-md border p-3 text-sm">
      {rows.map(([label, value]) => (
        <React.Fragment key={label}>
          <dt className="text-muted-foreground">{label}</dt>
          <dd className="font-mono">{value || '—'}</dd>
        </React.Fragment>
      ))}
    </dl>
  );
}
