'use client';

/**
 * VerifyTokenCard: PlatformIAMService.VerifyToken from the tokens page. It
 * posts a token to POST /api/v1/iam/tokens/verify through the SDK's
 * iam.verifyToken and shows the server's verdict and claims (row #2053).
 */
import React, { useState } from 'react';
import { useIAM } from '@/hooks';
import { Gated } from '@/components/features/capabilities/gated';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { AlertCircle, Loader2, ShieldCheck } from 'lucide-react';

export const VERIFY_TOKEN_OP = 'POST /api/v1/iam/tokens/verify';

interface Verdict {
  valid: boolean;
  reason?: string;
  userId?: string;
  tenantId?: string;
  scopes?: string[];
  roles?: string[];
  expiresAt?: number;
}

function expiry(seconds?: number): string | undefined {
  if (seconds === undefined || !Number.isFinite(seconds) || seconds <= 0) {
    return undefined;
  }
  return new Date(seconds * 1000).toISOString();
}

export function VerifyTokenCard() {
  const iam = useIAM();
  const [token, setToken] = useState('');
  const [verifying, setVerifying] = useState(false);
  const [verdict, setVerdict] = useState<Verdict | null>(null);
  const [error, setError] = useState<string | null>(null);

  const verify = async (e: React.FormEvent) => {
    e.preventDefault();
    const value = token.trim();
    if (!value) {
      return;
    }
    setVerifying(true);
    setVerdict(null);
    setError(null);
    try {
      const res = await iam.verifyToken({ token: value });
      if (res.success && res.data) {
        setVerdict(res.data);
      } else {
        setError(res.error?.message ?? 'Token verification failed');
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Token verification failed');
    } finally {
      setVerifying(false);
    }
  };

  const expires = expiry(verdict?.expiresAt);

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <ShieldCheck className="h-5 w-5" />
          Verify Token
        </CardTitle>
      </CardHeader>
      <CardContent className="space-y-4">
        <form onSubmit={verify} className="flex items-end gap-2">
          <div className="flex-1 space-y-2">
            <Label htmlFor="iam-verify-token">Token to verify</Label>
            <Input
              id="iam-verify-token"
              type="password"
              autoComplete="off"
              value={token}
              onChange={(e) => setToken(e.target.value)}
            />
          </div>
          <Gated op={VERIFY_TOKEN_OP}>
            <Button type="submit" disabled={verifying}>
              {verifying && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}
              Verify token
            </Button>
          </Gated>
        </form>

        {error && (
          <Alert variant="destructive" data-testid="iam-token-verify-error">
            <AlertCircle className="h-4 w-4" />
            <AlertTitle>Verification failed</AlertTitle>
            <AlertDescription>{error}</AlertDescription>
          </Alert>
        )}

        {verdict && (
          <div data-testid="iam-token-verdict" className="space-y-1 text-sm">
            <p className="font-medium">{verdict.valid ? 'Valid token' : 'Invalid token'}</p>
            {verdict.reason && <p>Reason: {verdict.reason}</p>}
            {verdict.userId && <p>Subject: {verdict.userId}</p>}
            {verdict.tenantId && <p>Tenant: {verdict.tenantId}</p>}
            {verdict.scopes && verdict.scopes.length > 0 && <p>Scopes: {verdict.scopes.join(', ')}</p>}
            {verdict.roles && verdict.roles.length > 0 && <p>Roles: {verdict.roles.join(', ')}</p>}
            {expires && <p>Expires: {expires}</p>}
          </div>
        )}
      </CardContent>
    </Card>
  );
}
