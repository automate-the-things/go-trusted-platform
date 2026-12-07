"use client";

import { NotEnabled } from "@/components/features/capabilities/not-enabled";
import { CAPABILITY_NOT_OFFERED_REASON } from "@/hooks/use-capabilities";

/**
 * Certificate Requests Page
 *
 * The server serves no certificate-request (CSR queue) route and the SDK has
 * no list, approve or reject call, so the page shows the shared "not enabled
 * on this server" state instead of a simulated approve/deny table (#2033
 * slice 6, owner question 3).
 */
export default function CertificateRequestsPage() {
  return (
    <div className="flex flex-col gap-6">
      <div>
        <h1 className="text-3xl font-bold tracking-tight">Certificate Requests</h1>
        <p className="text-muted-foreground">
          Review and manage certificate signing requests
        </p>
      </div>
      <NotEnabled
        testId="ca-requests-not-enabled"
        title="Certificate requests"
        reason={CAPABILITY_NOT_OFFERED_REASON}
      />
    </div>
  );
}
