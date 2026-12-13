'use client';

/**
 * DeviceConfigLookup resolves the profile configured for a device from its EK
 * serial or MAC address (#2049), through DeviceService.findConfigForDevice
 * (GET /api/v1/device/profiles/find-config?ek_serial=...&mac=...). The server
 * answers 400 ErrMissingDeviceIdentity when both are empty, so Find stays
 * disabled until one is filled. A null profile or a 404 is a miss; any other
 * refusal is shown as the server's message.
 */

import { useState } from 'react';
import { Loader2 } from 'lucide-react';
import { useDevice } from 'trusted-platform-sdk';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Gated } from '@/components/features/capabilities/gated';

export const MISS_TEXT = 'No profile is configured for this device';

interface ResolvedProfile {
  id: string | number;
  name?: string;
}

type Answer =
  | { state: 'found'; profile: ResolvedProfile }
  | { state: 'miss' }
  | { state: 'failed'; message: string };

export interface DeviceConfigLookupProps {
  /** The capability op that gates Find: GET /api/v1/device/profiles/find-config. */
  op: string;
}

function isNotFound(err: unknown): boolean {
  if (err === null || typeof err !== 'object') return false;
  const { status, code } = err as { status?: unknown; code?: unknown };
  if (typeof status === 'number') return status === 404;
  return code === 'NOT_FOUND';
}

function messageOf(err: unknown): string {
  if (err instanceof Error) return err.message;
  if (err !== null && typeof err === 'object' && typeof (err as { message?: unknown }).message === 'string') {
    return (err as { message: string }).message;
  }
  return String(err);
}

export function DeviceConfigLookup({ op }: DeviceConfigLookupProps) {
  const deviceService = useDevice();
  const [ekSerial, setEkSerial] = useState('');
  const [mac, setMac] = useState('');
  const [busy, setBusy] = useState(false);
  const [answer, setAnswer] = useState<Answer | undefined>(undefined);

  const ekValue = ekSerial.trim();
  const macValue = mac.trim();
  const noIdentity = ekValue === '' && macValue === '';

  const find = async () => {
    if (noIdentity) return;
    setBusy(true);
    try {
      const res = await deviceService.findConfigForDevice({
        ...(ekValue && { ekSerial: ekValue }),
        ...(macValue && { macAddress: macValue }),
      });
      if (!res.success) {
        setAnswer(
          isNotFound(res.error)
            ? { state: 'miss' }
            : { state: 'failed', message: res.error?.message ?? 'request failed' }
        );
        return;
      }
      // A miss can arrive as a null body, which the client hands back as an
      // empty envelope; only an answer carrying a profile id is a profile.
      const profile = res.data as Partial<ResolvedProfile> | null | undefined;
      const id = profile && typeof profile === 'object' ? profile.id : undefined;
      setAnswer(
        profile && id !== undefined && id !== null && id !== ''
          ? { state: 'found', profile: { id, name: profile.name } }
          : { state: 'miss' }
      );
    } catch (err) {
      setAnswer(isNotFound(err) ? { state: 'miss' } : { state: 'failed', message: messageOf(err) });
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card data-testid="device-config-lookup">
      <CardHeader>
        <CardTitle>Find config</CardTitle>
        <CardDescription>The profile configured for a device, by EK serial or MAC address</CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        <div className="grid gap-4 md:grid-cols-2">
          <div className="space-y-2">
            <Label htmlFor="config-ek-serial">EK serial</Label>
            <Input id="config-ek-serial" value={ekSerial} onChange={(e) => setEkSerial(e.target.value)} />
          </div>
          <div className="space-y-2">
            <Label htmlFor="config-mac">Config MAC address</Label>
            <Input id="config-mac" value={mac} onChange={(e) => setMac(e.target.value)} />
          </div>
        </div>
        <Gated op={op}>
          <Button onClick={find} disabled={noIdentity || busy}>
            {busy && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}
            Find config
          </Button>
        </Gated>
        {answer && (
          <div data-testid="config-lookup-result" className="text-sm">
            {answer.state === 'found' && (
              <span>
                <span data-testid="config-profile-name" className="font-medium">
                  {answer.profile.name ?? ''}
                </span>{' '}
                <span className="font-mono text-muted-foreground">#{String(answer.profile.id)}</span>
              </span>
            )}
            {answer.state === 'miss' && <span className="text-muted-foreground">{MISS_TEXT}</span>}
            {answer.state === 'failed' && <span className="text-destructive">{answer.message}</span>}
          </div>
        )}
      </CardContent>
    </Card>
  );
}
