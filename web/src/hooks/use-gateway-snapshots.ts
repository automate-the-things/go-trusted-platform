'use client';

import * as React from 'react';

import { isServiceNotConfigured, useGateway, type GatewaySnapshot } from 'trusted-platform-sdk';

import { useCapabilities } from './use-capabilities';

export const OP_LIST_GATEWAY_SNAPSHOTS = 'GET /api/v1/gateway/snapshots';
export const OP_GET_GATEWAY_SNAPSHOT = 'GET /api/v1/gateway/snapshots/{gateway_id}';

// errorText turns an SDK error (string, Error or typed body) into one line.
export function errorText(err: unknown): string {
  if (typeof err === 'string') return err;
  if (err instanceof Error) return err.message;
  if (err && typeof err === 'object') {
    const e = err as { message?: unknown; error?: unknown };
    if (typeof e.message === 'string') return e.message;
    if (typeof e.error === 'string') return e.error;
  }
  return String(err);
}

export interface UseGatewaySnapshotsOptions {
  /** Poll interval in milliseconds. Omit or pass 0 to fetch once. */
  refreshMs?: number;
}

export interface UseGatewaySnapshotsResult {
  gateways: GatewaySnapshot[];
  isLoading: boolean;
  error: string | null;
  /** The server's reason when it does not offer ListGatewaySnapshots. */
  withheld: string | null;
  /** The read answered the typed not-configured 503. */
  notConfigured: boolean;
  refetch: () => Promise<void>;
}

/**
 * useGatewaySnapshots reads the reported gateways through the SDK's
 * GatewayService.listSnapshots (ListGatewaySnapshots, #2051), behind its
 * capability: when the server does not offer the op nothing is sent and
 * `withheld` carries the reason.
 */
export function useGatewaySnapshots(options: UseGatewaySnapshotsOptions = {}): UseGatewaySnapshotsResult {
  const { refreshMs = 0 } = options;
  const gateway = useGateway();
  const { loading: capsLoading, capability } = useCapabilities();
  const answer = capability(OP_LIST_GATEWAY_SNAPSHOTS);
  const enabled = answer.enabled;
  const withheld = !capsLoading && !enabled ? (answer.reason ?? 'not offered by this server') : null;

  const [gateways, setGateways] = React.useState<GatewaySnapshot[]>([]);
  const [inFlight, setInFlight] = React.useState(false);
  const [loaded, setLoaded] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);
  const [notConfigured, setNotConfigured] = React.useState(false);

  const mounted = React.useRef(true);
  React.useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  const refetch = React.useCallback(async () => {
    if (!enabled) return;
    setInFlight(true);
    try {
      const res = await gateway.listSnapshots();
      if (!mounted.current) return;
      if (res.success === false) {
        setNotConfigured(isServiceNotConfigured(res.error));
        setError(errorText(res.error));
        return;
      }
      setGateways(res.data?.snapshots ?? []);
      setNotConfigured(false);
      setError(null);
    } catch (err: unknown) {
      if (!mounted.current) return;
      setNotConfigured(isServiceNotConfigured(err));
      setError(errorText(err));
    } finally {
      if (mounted.current) {
        setInFlight(false);
        setLoaded(true);
      }
    }
  }, [enabled, gateway]);

  React.useEffect(() => {
    if (!enabled) return;
    // The first read starts on the next tick, not in the effect body.
    const first = setTimeout(() => void refetch(), 0);
    const id = refreshMs ? setInterval(() => void refetch(), refreshMs) : undefined;
    return () => {
      clearTimeout(first);
      if (id) clearInterval(id);
    };
  }, [enabled, refetch, refreshMs]);

  const isLoading = withheld === null && (inFlight || !loaded);
  return { gateways, isLoading, error, withheld, notConfigured, refetch };
}

export interface UseGatewaySnapshotResult {
  snapshot: GatewaySnapshot | null;
  error: string | null;
}

/**
 * useGatewaySnapshot reads one gateway's snapshot through
 * GatewayService.getSnapshot (GetGatewaySnapshot), behind its capability.
 * `reloadKey` reads it again when it changes.
 */
export function useGatewaySnapshot(gatewayId: string | undefined, reloadKey: unknown = 0): UseGatewaySnapshotResult {
  const gateway = useGateway();
  const { capability } = useCapabilities();
  const enabled = capability(OP_GET_GATEWAY_SNAPSHOT).enabled;
  const [state, setState] = React.useState<{ id?: string } & UseGatewaySnapshotResult>({ snapshot: null, error: null });

  React.useEffect(() => {
    if (!enabled || !gatewayId) return;
    let live = true;
    gateway.getSnapshot(gatewayId).then(
      (res) => {
        if (!live) return;
        if (res.success === false || !res.data?.snapshot) {
          setState({ id: gatewayId, snapshot: null, error: errorText(res.error ?? 'no snapshot') });
          return;
        }
        setState({ id: gatewayId, snapshot: res.data.snapshot, error: null });
      },
      (err: unknown) => {
        if (live) setState({ id: gatewayId, snapshot: null, error: errorText(err) });
      },
    );
    return () => {
      live = false;
    };
  }, [enabled, gateway, gatewayId, reloadKey]);

  // A snapshot read for another gateway is never shown for this one.
  if (!enabled || !gatewayId || state.id !== gatewayId) return { snapshot: null, error: null };
  return { snapshot: state.snapshot, error: state.error };
}
