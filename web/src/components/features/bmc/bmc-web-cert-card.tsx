'use client';

/**
 * BMCWebCertCard shows the BMC web certificate (#2039).
 *
 * It reads BMCService.GetWebCertificate (`GET /bmc/{profileID}/cert`) through
 * useBMCStatus on mount and on Refresh, words the days remaining, and warns
 * when fewer than 30 days remain or the certificate has expired. A refusal
 * from the control plane is shown verbatim.
 *
 * Replace certificate (#2040) sends BMCService.ReplaceWebCertificate
 * (`PUT /bmc/{profileID}/cert`) with the certificate and private key PEM,
 * gated on that route's capability. The server runs the BMC trust
 * transition (pin, DANE-EE record, enrollment) with the replace or refuses
 * it; a refusal is shown verbatim and the inputs are kept. The private key
 * lives only in its input until the request is sent, then is cleared.
 *
 * Restore factory certificate (`POST /bmc/{profileID}/cert/restore`) and
 * Enroll (`POST /bmc/{profileID}/enroll`) are each gated on their route's
 * capability and ask first. The server moves the pin, the TLSA records and
 * the device enrollment with the certificate on both (Codex P1, #2514), and
 * refuses an enrollment naming a device enrolled at another BMC host; a
 * refusal is shown verbatim.
 */

import { useCallback, useEffect, useState } from 'react';
import { Gated } from '@/components/features/capabilities/gated';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Textarea } from '@/components/ui/textarea';
import { Alert, AlertDescription } from '@/components/ui/alert';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { useBMCStatus, type BMCWebCertificate } from '@/hooks/use-bmc-status';
import { useCapabilities } from '@/hooks/use-capabilities';
import { NotEnabled } from '@/components/features/capabilities/not-enabled';

/** The capability op Replace certificate is gated on. */
export const BMC_REPLACE_CERT_OP = 'PUT /api/v1/bmc/{profileID:[0-9]+}/cert';

// The route the Restore factory certificate control is gated on.
export const BMC_RESTORE_CERT_OP = 'POST /api/v1/bmc/{profileID:[0-9]+}/cert/restore';

// The route the Enroll BMC control is gated on.
export const BMC_ENROLL_OP = 'POST /api/v1/bmc/{profileID:[0-9]+}/enroll';

interface EnrollOutcome {
  deviceID: string;
  endpoint: string;
  pin: string;
  steps: Array<{ name: string; ok: boolean; detail?: string }>;
}

interface RestoreOutcome {
  deviceID: string;
  subject: string;
  sha256: string;
  steps: Array<{ name: string; ok: boolean; detail?: string }>;
}

/** Days remaining under which the card warns. */
export const BMC_CERT_WARN_DAYS = 30;

export interface BMCWebCertCardProps {
  profileID: string;
}

/**
 * certExpired reports whether a certificate has expired. days_remaining is a
 * whole-day count from the server, so a certificate whose not_after passed
 * earlier today still reports 0: not_after decides, and an unparsable
 * not_after falls back to days_remaining.
 */
export function certExpired(cert: BMCWebCertificate, now = Date.now()): boolean {
  return cert.days_remaining < 0 || Date.parse(cert.not_after) <= now;
}

/** certExpiryText words the days remaining of a certificate. */
export function certExpiryText(days: number, expired = days < 0): string {
  if (days < 0) {
    const ago = -days;
    return `Expired ${ago} ${ago === 1 ? 'day' : 'days'} ago`;
  }
  if (days === 0) return expired ? 'Expired today' : 'Expires today';
  if (days === 1) return 'Expires in 1 day';
  return `Expires in ${days} days`;
}

function expiryVariant(days: number, expired: boolean): 'destructive' | 'secondary' | 'outline' {
  if (expired) return 'destructive';
  if (days < BMC_CERT_WARN_DAYS) return 'secondary';
  return 'outline';
}

// #2033 slice 3: the card reads its op first and requests nothing while it is off.
export function BMCWebCertCard({ profileID }: BMCWebCertCardProps) {
  const { loading, capability } = useCapabilities();
  const cap = capability('GET /api/v1/bmc/{profileID:[0-9]+}/cert');
  if (loading) return null;
  if (!cap.enabled) {
    return <NotEnabled testId="bmc-web-cert-not-enabled" title="The BMC web certificate" reason={cap.reason} />;
  }
  return <BMCWebCertCardBody profileID={profileID} />;
}

function BMCWebCertCardBody({ profileID }: BMCWebCertCardProps) {
  const { getWebCertificate, replaceWebCertificate, restoreFactoryCert, enrollBMC } = useBMCStatus(profileID);
  const [enrollDeviceID, setEnrollDeviceID] = useState('');
  const [enrolling, setEnrolling] = useState(false);
  const [enrolled, setEnrolled] = useState<EnrollOutcome | null>(null);
  const [enrollError, setEnrollError] = useState<string | null>(null);
  const [restoring, setRestoring] = useState(false);
  const [restored, setRestored] = useState<RestoreOutcome | null>(null);
  const [restoreError, setRestoreError] = useState<string | null>(null);
  const [cert, setCert] = useState<BMCWebCertificate | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [certPEM, setCertPEM] = useState('');
  const [keyPEM, setKeyPEM] = useState('');
  const [replacing, setReplacing] = useState(false);
  const [replaced, setReplaced] = useState<string | null>(null);
  const [replaceError, setReplaceError] = useState<string | null>(null);

  const reload = useCallback(async () => {
    setLoading(true);
    const res = await getWebCertificate();
    if (res.success && res.data) {
      setCert(res.data);
      setError(null);
    } else {
      setCert(null);
      setError(res.error?.message ?? 'request failed');
    }
    setLoading(false);
  }, [getWebCertificate]);

  useEffect(() => {
    // State is set only in the read's callback, and not after unmount.
    let live = true;
    void getWebCertificate().then(
      (res) => {
        if (!live) return;
        if (res.success && res.data) {
          setCert(res.data);
          setError(null);
        } else {
          setCert(null);
          setError(res.error?.message ?? 'request failed');
        }
      },
      // A rejected read shows its error rather than escaping unhandled.
      (e: unknown) => {
        if (!live) return;
        setCert(null);
        setError(e instanceof Error ? e.message : 'request failed');
      },
    );
    return () => {
      live = false;
    };
  }, [getWebCertificate]);

  const replace = useCallback(async () => {
    setReplacing(true);
    setReplaced(null);
    setReplaceError(null);
    try {
      const res = await replaceWebCertificate(certPEM, keyPEM);
      if (res.success) {
        // The key leaves the page with the request.
        setCertPEM('');
        setKeyPEM('');
        setReplaced(res.data?.status ?? 'ok');
        await reload();
      } else {
        setReplaceError(res.error?.message ?? 'request failed');
      }
    } catch (e: unknown) {
      setReplaceError(e instanceof Error ? e.message : 'request failed');
    } finally {
      setReplacing(false);
    }
  }, [replaceWebCertificate, certPEM, keyPEM, reload]);

  const restore = useCallback(async () => {
    // The restore swaps the certificate the BMC presents: ask first.
    if (!window.confirm(`Restore the factory web certificate on BMC profile ${profileID}?`)) return;
    setRestoring(true);
    setRestored(null);
    setRestoreError(null);
    try {
      const res = await restoreFactoryCert();
      if (res.success && res.data) {
        setRestored({
          deviceID: res.data.device_id,
          subject: res.data.new_cert_meta.subject,
          sha256: res.data.new_cert_meta.sha256,
          steps: res.data.steps,
        });
        await reload();
      } else {
        setRestoreError(res.error?.message ?? 'request failed');
      }
    } catch (e: unknown) {
      setRestoreError(e instanceof Error ? e.message : 'request failed');
    } finally {
      setRestoring(false);
    }
  }, [restoreFactoryCert, profileID, reload]);

  const enroll = useCallback(async () => {
    // The enrollment pins the BMC certificate on a device: ask first.
    const target = enrollDeviceID.trim() ? `device ${enrollDeviceID.trim()}` : 'the device enrolled at the BMC host';
    if (!window.confirm(`Enroll BMC profile ${profileID} on ${target}?`)) return;
    setEnrolling(true);
    setEnrolled(null);
    setEnrollError(null);
    try {
      const res = await enrollBMC(enrollDeviceID);
      if (res.success && res.data) {
        setEnrolled({
          deviceID: res.data.device_id,
          endpoint: res.data.endpoint,
          pin: res.data.pin_spki_sha256,
          steps: res.data.steps ?? [],
        });
        await reload();
      } else {
        setEnrollError(res.error?.message ?? 'request failed');
      }
    } catch (e: unknown) {
      setEnrollError(e instanceof Error ? e.message : 'request failed');
    } finally {
      setEnrolling(false);
    }
  }, [enrollBMC, enrollDeviceID, profileID, reload]);

  const replaceReady = certPEM.trim() !== '' && keyPEM.trim() !== '' && !replacing;
  const expired = cert !== null && certExpired(cert);

  return (
    <Card>
      <CardHeader>
        <CardTitle>BMC web certificate</CardTitle>
        <CardDescription>BMC profile {profileID}</CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        {error !== null && <p role="alert">Web certificate unavailable: {error}</p>}
        {cert && (
          <>
            <dl data-testid="bmc-web-cert" className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-sm">
              <dt>Subject</dt>
              <dd>{cert.subject}</dd>
              <dt>Issuer</dt>
              <dd>{cert.issuer}</dd>
              <dt>Serial number</dt>
              <dd>{cert.serial_number}</dd>
              <dt>Not before</dt>
              <dd>{cert.not_before}</dd>
              <dt>Not after</dt>
              <dd>{cert.not_after}</dd>
              <dt>Expiry</dt>
              <dd>
                <Badge variant={expiryVariant(cert.days_remaining, expired)}>
                  <span data-testid="bmc-cert-expiry">{certExpiryText(cert.days_remaining, expired)}</span>
                </Badge>
              </dd>
            </dl>
            {(expired || cert.days_remaining < BMC_CERT_WARN_DAYS) && (
              <Alert data-testid="bmc-cert-warning" variant={expired ? 'destructive' : 'default'}>
                <AlertDescription>
                  {expired
                    ? 'The BMC web certificate has expired.'
                    : `The BMC web certificate expires in fewer than ${BMC_CERT_WARN_DAYS} days.`}
                </AlertDescription>
              </Alert>
            )}
          </>
        )}
        <Button variant="outline" size="sm" disabled={loading} onClick={() => void reload()}>
          Refresh
        </Button>
        <div className="space-y-2" data-testid="bmc-cert-replace">
          <div className="space-y-1">
            <Label htmlFor="bmc-cert-pem">Certificate PEM</Label>
            <Textarea
              id="bmc-cert-pem"
              rows={4}
              spellCheck={false}
              value={certPEM}
              onChange={(e) => setCertPEM(e.target.value)}
            />
          </div>
          <div className="space-y-1">
            <Label htmlFor="bmc-key-pem">Private key PEM</Label>
            <Textarea
              id="bmc-key-pem"
              rows={4}
              spellCheck={false}
              autoComplete="off"
              value={keyPEM}
              onChange={(e) => setKeyPEM(e.target.value)}
            />
          </div>
          <Gated op={BMC_REPLACE_CERT_OP}>
            <Button size="sm" disabled={!replaceReady} onClick={() => void replace()}>
              Replace certificate
            </Button>
          </Gated>
          {replaced !== null && (
            <p role="status" data-testid="bmc-cert-replaced">
              Web certificate replaced: {replaced}
            </p>
          )}
          {replaceError !== null && (
            <p role="alert" data-testid="bmc-cert-replace-error">
              Replace refused: {replaceError}
            </p>
          )}
        </div>
        <div className="space-y-2" data-testid="bmc-cert-restore">
          <Gated op={BMC_RESTORE_CERT_OP}>
            <Button variant="destructive" size="sm" disabled={restoring} onClick={() => void restore()}>
              Restore factory certificate
            </Button>
          </Gated>
          {restored !== null && (
            <>
              <p role="status" data-testid="bmc-restore-result">
                Factory certificate restored on device {restored.deviceID}: {restored.subject} (SHA-256{' '}
                {restored.sha256})
              </p>
              <ul data-testid="bmc-restore-steps" className="text-sm">
                {restored.steps.map((step, i) => (
                  <li key={`${i}-${step.name}`}>
                    {`${step.name}: ${step.ok ? 'ok' : 'failed'}${step.detail ? ` (${step.detail})` : ''}`}
                  </li>
                ))}
              </ul>
            </>
          )}
          {restoreError !== null && (
            <p role="alert" data-testid="bmc-restore-error">
              Restore refused: {restoreError}
            </p>
          )}
        </div>
        <div className="space-y-2" data-testid="bmc-enroll">
          <div className="space-y-1">
            <Label htmlFor="bmc-enroll-device">Device ID</Label>
            <Input
              id="bmc-enroll-device"
              inputMode="numeric"
              placeholder="the device enrolled at the BMC host"
              value={enrollDeviceID}
              onChange={(e) => setEnrollDeviceID(e.target.value)}
            />
          </div>
          <Gated op={BMC_ENROLL_OP}>
            <Button size="sm" disabled={enrolling} onClick={() => void enroll()}>
              Enroll BMC
            </Button>
          </Gated>
          {enrolled !== null && (
            <>
              <p role="status" data-testid="bmc-enroll-result">
                BMC enrolled on device {enrolled.deviceID} at {enrolled.endpoint} (pinned SPKI SHA-256 {enrolled.pin})
              </p>
              <ul data-testid="bmc-enroll-steps" className="text-sm">
                {enrolled.steps.map((step, i) => (
                  <li key={`${i}-${step.name}`}>
                    {`${step.name}: ${step.ok ? 'ok' : 'failed'}${step.detail ? ` (${step.detail})` : ''}`}
                  </li>
                ))}
              </ul>
            </>
          )}
          {enrollError !== null && (
            <p role="alert" data-testid="bmc-enroll-error">
              Enrollment refused: {enrollError}
            </p>
          )}
        </div>
      </CardContent>
    </Card>
  );
}
