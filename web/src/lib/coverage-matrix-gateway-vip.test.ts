// @vitest-environment node
import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { webPath } from './web-path';

/**
 * UI epic #1665 coverage-matrix slice 15 (#2052, ruling 972): the gateway
 * VIP, LB/NAT64 status and perf operations are covered by the gateway page
 * and a real-server spec that visits it.
 */

const matrix = fs
  .readFileSync(path.resolve(process.cwd(), '..', 'docs', 'ui', 'coverage-matrix.md'), 'utf8')
  .split('\n');

const page = '`(dashboard)/networking/gateway/page.tsx`';
const V = '`real-server/gateway-vips.spec.ts`';
const F = '`real-server/gateway-perf-flows.spec.ts`';

const rows: Array<[string, string, string]> = [
  ['AddVIP', 'POST /lb/vips', V],
  ['RemoveVIP', 'DELETE /lb/vips/{protocol}/{address}/{port}', V],
  ['GetVIP', 'GET /lb/vips/{protocol}/{address}/{port}', V],
  ['ListVIPs', 'GET /lb/vips', V],
  ['SetVIPBackends', 'PUT /lb/vips/{protocol}/{address}/{port}/backends', V],
  ['GetLBStatus', 'GET /lb/status', V],
  ['GetNAT64Status', 'GET /nat64/status', V],
  ['GetPerfFlows', 'POST /perf/flows', F],
  ['GetPerfDatapath', 'GET /perf/datapath', V],
  ['GetPerfConntrack', 'GET /perf/conntrack', V],
];

describe('coverage matrix: GatewayService VIPs, status and perf', () => {
  it('lists each slice-15 operation as gated-off for the console credential gap and the missing e2e datapath', () => {
    // The console's sign-in carries no scoped system-tenant credential, so
    // the console holds every one of these controls off (#2703 review, row
    // #1990); and the real-server platformd has no gatewayd datapath socket,
    // so the router lists every route not configured (#2703 Codex): none may
    // claim covered.
    for (const [op, route, spec] of rows) {
      const want = `| \`GatewayService.${op}\` | \`${route}\` | ${page} | - | ${spec} | gated-off: console sign-in carries no scoped system-tenant gateway credential (#1990); e2e platformd has no gatewayd datapath socket (gateway_datapath_socket) |`;
      expect(
        matrix.filter((line) => line === want),
        `GatewayService.${op} row`,
      ).toHaveLength(1);
    }
  });

  it('names files that exist', () => {
    for (const file of [
      'src/app/(dashboard)/networking/gateway/page.tsx',
      'e2e/real-server/gateway-vips.spec.ts',
      'e2e/real-server/gateway-perf-flows.spec.ts',
    ]) {
      expect(fs.existsSync(webPath(file)), file).toBe(true);
    }
  });

  it('the gateway real-server specs take the server-issued session fixture and never skip', () => {
    // Codex round 3 on #2163: the old integration fixture skipped when no
    // admin token was set; the specs now take a server-issued session and fail.
    // Main's overlay spec owns test/integration/web/fixtures/admin-session.fixture.ts
    // since #2164, so this check only pins the gateway specs.
    for (const file of [
      'e2e/real-server/gateway-vips.spec.ts',
      'e2e/real-server/gateway-perf-flows.spec.ts',
    ]) {
      const text = fs.readFileSync(webPath(file), 'utf8');
      expect(text, file).not.toMatch(/\.skip\(/);
      expect(text, file).not.toMatch(/E2E_ADMIN_JWT/);
      expect(text, file).not.toMatch(/admin-session\.fixture/);
      expect(text, file).toContain("from './fixtures'");
    }
  });

  it('the gateway specs assert the not-configured disabled state and send nothing', () => {
    // Codex round 2 on #2703: the routes are listed not configured on the
    // real-server platformd, so the controls are disabled and no request is
    // sent; the tenant-refusal JSON assertion no longer applies.
    for (const file of ['e2e/real-server/gateway-vips.spec.ts', 'e2e/real-server/gateway-perf-flows.spec.ts']) {
      const text = fs.readFileSync(webPath(file), 'utf8');
      expect(text, file).toContain('not-configured: ');
      expect(text, file).toContain('gateway-perf');
      expect(text, file).toContain('toBeDisabled()');
      expect(text, file).toContain('toHaveLength(0)');
      expect(text, file).not.toContain('required tenant');
      expect(text, file).not.toMatch(/\.toBe\(403\)/);
      expect(text, file).not.toContain('res.ok()');
      // The console holds the controls off for the credential gap (#1990).
      expect(text, file).toContain("toHaveAttribute('data-integration-gap', 'true')");
      expect(text, file).toContain('(#1990)');
    }
    const vips = fs.readFileSync(webPath('e2e/real-server/gateway-vips.spec.ts'), 'utf8');
    for (const want of ["'gateway-lb'", "'gateway-nat64'", 'vips-list-unavailable', "'vip-add'"]) {
      expect(vips, want).toContain(want);
    }
    expect(vips).not.toContain("getByTestId('vip-add').click()");
  });

  it('the real-server harness starts no e2e datapath', () => {
    // Tenant round 23 on #2703: no spec reaches a datapath, so the harness
    // carries none.
    const read = (rel: string) => fs.readFileSync(webPath(rel), 'utf8');
    expect(read('e2e/real-server/platformd.test.yaml')).not.toContain('__E2E_DATAPATH_SOCKET__');
    expect(read('e2e/real-server/global-setup.ts')).not.toContain('E2E_DATAPATH_BIN');
    const makefilePath = path.resolve(process.cwd(), '..', 'Makefile');
    const makefile = fs.readFileSync(makefilePath, 'utf8');
    expect(makefile).not.toContain('./test/e2e/datapath');
    // Joined onto the Makefile's directory, not a repo-root resolve call: the
    // read-paths scan lists every such call, and this dir must not exist.
    const repoRoot = path.dirname(makefilePath);
    expect(fs.existsSync(path.join(repoRoot, 'test', 'e2e', 'datapath'))).toBe(false);
  });

  it('the status summary and proposed slice 15 count the ten operations as partial (gated-off)', () => {
    // The area row counts the GatewayService operation rows by status (a
    // gated-off row counts as partial), so other gateway slices landing on
    // main move its numbers; derive them instead of pinning them.
    const summary = matrix.indexOf('## Status summary by area');
    expect(summary, 'status summary heading').toBeGreaterThan(0);
    const statuses = matrix
      .slice(0, summary)
      .filter((line) => line.startsWith('| `GatewayService.'))
      .map((line) => line.split('|').at(-2)?.trim() ?? '');
    const count = (pred: (s: string) => boolean) => statuses.filter(pred).length;
    const covered = count((s) => s === 'covered');
    const partial = count((s) => s.startsWith('partial') || s.startsWith('gated-off'));
    const missing = count((s) => s.startsWith('missing'));
    const notUI = count((s) => s.startsWith('not-UI'));
    const blocked = count((s) => s.startsWith('blocked'));
    expect(partial, 'partial GatewayService rows').toBeGreaterThanOrEqual(rows.length);
    expect(covered + partial + missing + notUI + blocked, 'every GatewayService row classified').toBe(statuses.length);
    const area = `| GatewayService | ${statuses.length} | ${covered} | ${partial} | ${missing} | ${notUI} | ${blocked} |`;
    expect(
      matrix.filter((line) => line === area),
      'GatewayService area row',
    ).toHaveLength(1);
    expect(
      matrix.filter((line) => line.startsWith('| **Total** |')),
      'Total line',
    ).toHaveLength(1);

    const slice = matrix.filter((line) => line.startsWith('15. **GatewayService (2/2)'));
    expect(slice, 'proposed slice 15').toHaveLength(1);
    const text = slice[0] ?? '';
    expect(text).toContain('10 operations (0 missing, 10 partial)');
    expect(text).toContain('gated-off');
    expect(text).toContain('#2052');
    expect(text).toContain('#1990');
    for (const [op] of rows) {
      expect(text, op).toContain(op);
    }
    expect(text).not.toContain('0 operations left');
    expect(text).not.toContain('are covered');
  });
});
