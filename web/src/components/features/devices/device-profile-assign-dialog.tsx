'use client';

/**
 * DeviceProfileAssignDialog — Assign to device on the device profiles page (#2049).
 *
 * Assigns the profile to a device named by any of its device ID, EK serial or
 * MAC address through the SDK DeviceService assignProfileToDevice,
 * POST /api/v1/device/profiles/{id}/assign; the profile id travels in the
 * path only. Assign stays disabled until one identity is filled and is
 * capability-gated on the server's assign route; a refusal is shown as a
 * destructive toast carrying the server's message. The caller keys the
 * dialog by profile id, so each profile opens with empty fields.
 */

import { useState } from 'react';
import { useDevice, type AssignProfileToDeviceRequest, type DeviceProfile } from 'trusted-platform-sdk';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import { Gated } from '@/components/features/capabilities/gated';
import { useToast } from '@/hooks/use-toast';

export const PROFILE_ASSIGN_OP = 'POST /api/v1/device/profiles/{id:[0-9]+}/assign';

export interface DeviceProfileAssignDialogProps {
  profile: DeviceProfile | null;
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onAssigned?: () => void;
}

export function DeviceProfileAssignDialog({ profile, open, onOpenChange, onAssigned }: DeviceProfileAssignDialogProps) {
  const deviceService = useDevice();
  const { toast } = useToast();
  const [deviceId, setDeviceId] = useState('');
  const [ekSerial, setEkSerial] = useState('');
  const [macAddress, setMacAddress] = useState('');
  const [busy, setBusy] = useState(false);

  const identity = { deviceId: deviceId.trim(), ekSerial: ekSerial.trim(), macAddress: macAddress.trim() };
  const empty = identity.deviceId === '' && identity.ekSerial === '' && identity.macAddress === '';

  const fail = (message: string) => {
    toast({ title: 'Profile assignment failed', description: message, variant: 'destructive' });
  };

  const assign = async () => {
    if (!profile || empty) return;
    const request: AssignProfileToDeviceRequest = { profileId: String(profile.id) };
    if (identity.deviceId) request.deviceId = identity.deviceId;
    if (identity.ekSerial) request.ekSerial = identity.ekSerial;
    if (identity.macAddress) request.macAddress = identity.macAddress;
    setBusy(true);
    try {
      const res = await deviceService.assignProfileToDevice(request);
      if (!res.success) {
        fail(res.error?.message ?? 'profile not assigned');
        return;
      }
      toast({ title: 'Profile assigned', description: `${profile.name} was assigned.` });
      onAssigned?.();
      onOpenChange(false);
    } catch (error) {
      fail(error instanceof Error ? error.message : String(error));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog open={open && profile !== null} onOpenChange={onOpenChange}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>Assign to device</DialogTitle>
          <DialogDescription>
            Name the device by its device ID, EK serial or MAC address; one is enough.
          </DialogDescription>
        </DialogHeader>
        <div className="space-y-4">
          <div className="space-y-2">
            <Label htmlFor="device-profile-assign-device-id">Device ID</Label>
            <Input
              id="device-profile-assign-device-id"
              aria-label="Device ID"
              value={deviceId}
              onChange={(e) => setDeviceId(e.target.value)}
            />
          </div>
          <div className="space-y-2">
            <Label htmlFor="device-profile-assign-ek-serial">EK serial</Label>
            <Input
              id="device-profile-assign-ek-serial"
              aria-label="EK serial"
              value={ekSerial}
              onChange={(e) => setEkSerial(e.target.value)}
            />
          </div>
          <div className="space-y-2">
            <Label htmlFor="device-profile-assign-mac">MAC address</Label>
            <Input
              id="device-profile-assign-mac"
              aria-label="MAC address"
              value={macAddress}
              onChange={(e) => setMacAddress(e.target.value)}
            />
          </div>
        </div>
        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)} disabled={busy}>
            Cancel
          </Button>
          <Gated op={PROFILE_ASSIGN_OP}>
            <Button onClick={assign} disabled={busy || empty}>
              Assign
            </Button>
          </Gated>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
