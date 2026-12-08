// @vitest-environment node
import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';

const matrixPath = path.resolve(process.cwd(), '..', 'docs', 'ui', 'coverage-matrix.md');
const lines = fs.readFileSync(matrixPath, 'utf8').split('\n');

const md = (p: string) => '`' + p + '`';

const gatewayPage = '(dashboard)/networking/gateway/page.tsx';
const ipamPage = '(dashboard)/networking/gateway/ipam/page.tsx';

const snapshotsSpec = 'real-server/gateway-snapshots.spec.ts';
const gatewaySpec = 'real-server/gateway.spec.ts';

// [operation, REST, Web page cell, Playwright spec]
// The TPMService slice 31 rows are pinned by coverage-matrix-tpm.test.ts (#2068).
const rows: Array<[string, string, string, string]> = [
  ['GatewayService.SetGatewayMode', 'POST /mode', md(gatewayPage), snapshotsSpec],
  ['GatewayService.GetGatewaySnapshot', 'GET /state/{id}', md(gatewayPage), snapshotsSpec],
  ['GatewayService.ListGatewaySnapshots', 'GET /state', md(gatewayPage), snapshotsSpec],
  ['GatewayService.ListBGPPeers', 'GET /bgp/peers', md(gatewayPage), snapshotsSpec],
  ['GatewayService.AnnouncePrefix', 'POST /bgp/prefixes', md(gatewayPage), snapshotsSpec],
  ['GatewayService.WithdrawPrefix', 'DELETE /bgp/prefixes', md(gatewayPage), snapshotsSpec],
  ['GatewayService.AllocateIP', 'POST /ipam/allocations', md(ipamPage), gatewaySpec],
  ['GatewayService.ReleaseIP', 'DELETE /ipam/allocations', md(ipamPage), gatewaySpec],
  ['GatewayService.ListAllocations', 'GET /ipam/allocations', md(ipamPage), gatewaySpec],
];

describe('coverage matrix: the shipped GatewayService rows and the TPM pages', () => {
  for (const [op, route, page, spec] of rows) {
    it(`lists ${op} as covered by ${spec}`, () => {
      const want = `| \`${op}\` | \`${route}\` | ${page} | - | ${md(spec)} | covered |`;
      expect(lines.filter((l) => l === want), op).toHaveLength(1);
    });
  }

  it('names files that exist', () => {
    const files = [
      path.resolve(process.cwd(), '..', 'web', 'src/app/(dashboard)/tpm/provision/page.tsx'),
      path.resolve(process.cwd(), '..', 'web', 'src/app/(dashboard)/tpm/quote/page.tsx'),
      path.resolve(process.cwd(), '..', 'web', 'src/app/(dashboard)/tpm/keys/page.tsx'),
      path.resolve(process.cwd(), '..', 'web', 'src/app/(dashboard)/tpm/status/page.tsx'),
      path.resolve(process.cwd(), '..', 'web', 'src/app/(dashboard)/networking/gateway/page.tsx'),
      path.resolve(process.cwd(), '..', 'web', 'src/app/(dashboard)/networking/gateway/ipam/page.tsx'),
      path.resolve(process.cwd(), '..', 'web', 'e2e/real-server/tpm-provision-quote.spec.ts'),
      path.resolve(process.cwd(), '..', 'web', 'e2e/real-server/tpm-keys.spec.ts'),
      path.resolve(process.cwd(), '..', 'web', 'e2e/real-server/gateway-snapshots.spec.ts'),
      path.resolve(process.cwd(), '..', 'web', 'e2e/real-server/gateway.spec.ts'),
    ];
    for (const f of files) {
      expect(fs.existsSync(f), f).toBe(true);
    }
  });
});
