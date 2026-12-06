'use client';

import { TenantBarrierCard } from '@/components/features/tenant/tenant-barrier-card';
import { TenantDEKCard } from '@/components/features/tenant/tenant-dek-card';
import { PageHeader } from '@/components/layout/page-header';
import { useAuth } from '@/contexts/AuthContext';

export default function TenantBarrierPage() {
  const { tenantId, user } = useAuth();
  // The session identity: a tenant switch or a user switch within the same
  // tenant both change it.
  const session = `${tenantId}:${user?.id ?? ''}`;

  return (
    <div className="space-y-6">
      <PageHeader title="Tenant keys" description="The tenant's key barrier and data encryption key" />
      {tenantId ? (
        <>
          {/* Keyed by tenant and user: a tenant switch or a user switch remounts
              the cards, so no open dialog or form state (a typed passphrase)
              from the previous session survives. */}
          <TenantBarrierCard key={`barrier-${session}`} tenantId={tenantId} />
          <TenantDEKCard key={`dek-${session}`} tenantId={tenantId} />
        </>
      ) : (
        <p className="text-sm text-muted-foreground">No tenant selected</p>
      )}
    </div>
  );
}
