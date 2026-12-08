'use client';

/**
 * Token issue and revoke (PlatformIAMService.CreateToken and RevokeToken,
 * row #2053). The server serves POST /api/v1/iam/tokens and
 * DELETE /api/v1/iam/tokens/{id} but answers both 501: tokens are issued by
 * the OIDC login flow and the pinned IAM service has no issue or revoke
 * (pkg/webservice/v1/rest/iam ErrTokenOperationUnimplemented). Both controls
 * are gated off with that reason until the IAM service implements them.
 */
import React from 'react';
import { Gated } from '@/components/features/capabilities/gated';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { KeyRound } from 'lucide-react';

export const CREATE_TOKEN_OP = 'POST /api/v1/iam/tokens';
export const REVOKE_TOKEN_OP = 'DELETE /api/v1/iam/tokens/{id}';

/** The server's 501 reason for both routes, without its package prefix. */
export const TOKEN_ISSUE_UNAVAILABLE =
  'Not implemented: tokens are issued by the OIDC login flow, and the pinned IAM service exposes no token issue or revoke';

export function TokenIssueCard() {
  return (
    <Card data-testid="iam-token-issue">
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <KeyRound className="h-5 w-5" />
          Issue and revoke tokens
        </CardTitle>
        <p data-testid="iam-token-issue-unavailable" className="text-sm text-muted-foreground">
          {TOKEN_ISSUE_UNAVAILABLE}
        </p>
      </CardHeader>
      <CardContent className="flex gap-2">
        <Gated op={CREATE_TOKEN_OP} unavailableReason={TOKEN_ISSUE_UNAVAILABLE}>
          <Button type="button">Create token</Button>
        </Gated>
        <Gated op={REVOKE_TOKEN_OP} unavailableReason={TOKEN_ISSUE_UNAVAILABLE}>
          <Button type="button" variant="destructive">
            Revoke token
          </Button>
        </Gated>
      </CardContent>
    </Card>
  );
}
