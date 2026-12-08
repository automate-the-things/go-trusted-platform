"use client";

import * as React from "react";

import { PageHeader } from "@/components/layout/page-header";

import { CeremonyClaimCertCard } from "./ceremony-claim-cert-card";
import { CeremonyClaimShareCard } from "./ceremony-claim-share-card";
import { CeremonyInitCard, type CeremonyStatusRead } from "./ceremony-init-card";
import { CeremonySignCSRCard } from "./ceremony-sign-csr-card";
import { CeremonyStatusCard } from "./ceremony-status-card";

export default function CeremonyPage() {
  // Bumped after a successful init and after a completed share claim (the
  // last claim makes the ceremony operational) so the status card fetches
  // again; the init and claim-share cards stay mounted, so the admin key and
  // the share they each show once stay on screen.
  const [statusVersion, setStatusVersion] = React.useState(0);
  // The status card's latest read: the init card holds Init until it says
  // the ceremony has not run (the bootstrap gate runs Init at first boot).
  const [statusRead, setStatusRead] = React.useState<CeremonyStatusRead>({ loading: true });
  return (
    <div>
      <PageHeader
        title="Bootstrap ceremony"
        description="State of the platform bootstrap ceremony, its initialization and officer CSR signing."
      />
      <CeremonyStatusCard refreshKey={statusVersion} onRead={setStatusRead} />
      <div className="mt-6 grid gap-6 lg:grid-cols-2">
        <CeremonyInitCard
          statusRead={statusRead}
          onInitialized={() => setStatusVersion((v) => v + 1)}
        />
        <CeremonySignCSRCard />
      </div>
      <div className="mt-6 grid gap-6 lg:grid-cols-2">
        <CeremonyClaimCertCard />
        <CeremonyClaimShareCard onClaimed={() => setStatusVersion((v) => v + 1)} />
      </div>
    </div>
  );
}
