'use client';

/**
 * KMS data keys page: GenerateDataKey (`POST /api/v1/kms/data-keys`) and
 * GenerateWrappedDataKey (`POST /api/v1/kms/data-keys/wrapped`) on the
 * useKMSDataKeys hook. Refusals are shown verbatim; the plaintext data key
 * is shown once and never stored, logged or toasted.
 */

import { PageHeader } from '@/components/layout/page-header';
import { NotEnabled } from '@/components/features/capabilities/not-enabled';
import { useCapabilities } from '@/hooks/use-capabilities';

import { DataKeyCard } from './data-key-card';
import { WrappedDataKeyCard } from './wrapped-data-key-card';

const DATA_KEY_OP = 'POST /api/v1/kms/data-keys';
const WRAPPED_DATA_KEY_OP = 'POST /api/v1/kms/data-keys/wrapped';

export default function DataKeysPage() {
  const { loading, capability } = useCapabilities();
  const dataKey = capability(DATA_KEY_OP);
  const wrapped = capability(WRAPPED_DATA_KEY_OP);
  if (!loading && !dataKey.enabled && !wrapped.enabled) {
    return <NotEnabled testId="kms-data-keys-not-enabled" title="Data keys" reason={dataKey.reason ?? wrapped.reason} />;
  }
  return (
    <div className="flex flex-col gap-6">
      <PageHeader title="Data keys" description="Generate envelope data keys under a KMS key." />
      <DataKeyCard />
      <WrappedDataKeyCard />
    </div>
  );
}
