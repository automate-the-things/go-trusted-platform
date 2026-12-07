// Pins the GatewayService rows of docs/ui/coverage-matrix.md to the work of
// #2051 (IPAM pools, gateway snapshots, admitted VTEPs): the page, the SDK
// calls and the real-server spec.
import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';

const matrixPath = path.resolve(process.cwd(), '..', 'docs', 'ui', 'coverage-matrix.md');
const matrix = fs.readFileSync(matrixPath, 'utf8').split('\n');

const md = (p: string) => '`' + p + '`';
const ipamPage = '(dashboard)/networking/ipam/page.tsx';
const ipamSpec = 'real-server/ipam.spec.ts';

const poolRows: Array<[string, string]> = [
  ['CreateIPAMPool', 'POST /api/v1/sdn/gateway/ipam/pools'],
  ['GetIPAMPool', 'GET /api/v1/sdn/gateway/ipam/pools/{id}'],
  ['UpdateIPAMPool', 'PUT /api/v1/sdn/gateway/ipam/pools/{id}'],
  ['DeleteIPAMPool', 'DELETE /api/v1/sdn/gateway/ipam/pools/{id}'],
];

const gatewayPage = '(dashboard)/networking/gateway/page.tsx';
const gatewaySpec = 'real-server/gateway.spec.ts';

const snapshotRows: Array<[string, string]> = [
  ['GetGatewaySnapshot', 'GET /api/v1/gateway/snapshots/{gateway_id}'],
  ['ListGatewaySnapshots', 'GET /api/v1/gateway/snapshots'],
  ['GetGatewayAdmittedVTEP', 'GET /api/v1/sdn/gateway/overlay/vteps/{vtep}'],
  ['ListGatewayAdmittedVTEPs', 'GET /api/v1/sdn/gateway/overlay/vteps'],
  // #2051 PR 3: the Gateway Mode card on the same page.
  ['SetGatewayMode', 'POST /api/v1/gateway/mode'],
];

// The GatewayService section's operation rows only; later tables may name
// the same operations.
function gatewayRows(): string[] {
  const section = matrix.indexOf('## GatewayService (`gateway.proto`)');
  expect(section).toBeGreaterThanOrEqual(0);
  const next = matrix.findIndex((line, i) => i > section && line.startsWith('## '));
  return matrix
    .slice(section, next === -1 ? undefined : next)
    .filter((line) => line.startsWith('| `GatewayService.'));
}

function status(line: string): string {
  const cells = line
    .split('|')
    .map((cell) => cell.trim())
    .filter(Boolean);
  return cells[cells.length - 1] ?? '';
}

function opName(line: string): string {
  return /^\| `GatewayService\.(\w+)`/.exec(line)?.[1] ?? '';
}

describe('coverage matrix: GatewayService (#2051)', () => {
  for (const [op, route] of snapshotRows) {
    it(`lists ${op} as covered by the gateway page and ${gatewaySpec}`, () => {
      const want = `| \`GatewayService.${op}\` | \`${route}\` | ${md(gatewayPage)} | - | ${md(gatewaySpec)} | covered |`;
      expect(matrix.filter((line) => line === want), op).toHaveLength(1);
    });
  }

  for (const [op, route] of poolRows) {
    it(`lists ${op} as covered by the IPAM page and ${ipamSpec}`, () => {
      const want = `| \`GatewayService.${op}\` | \`${route}\` | ${md(ipamPage)} | - | ${md(ipamSpec)} | covered |`;
      expect(matrix.filter((line) => line === want), op).toHaveLength(1);
    });
  }

  it('counts the GatewayService rows as the summary row says', () => {
    const rows = gatewayRows();
    // gated-off rows count as partial (the matrix legend).
    const covered = rows.filter((l) => status(l) === 'covered').length;
    const partial = rows.filter((l) => status(l) === 'partial' || status(l).startsWith('gated-off:')).length;
    const missing = rows.filter((l) => status(l) === 'missing').length;
    expect(covered + partial + missing, 'every row has a counted status').toBe(rows.length);
    const want = `| GatewayService | ${rows.length} | ${covered} | ${partial} | ${missing} | 0 | 0 |`;
    expect(matrix.filter((line) => line === want), want).toHaveLength(1);
  });

  it('slice 14 lists only the operations still open', () => {
    const item = matrix.filter((line) => line.startsWith('14. **GatewayService (1/2)'));
    expect(item).toHaveLength(1);
    const listed = item[0].slice(item[0].lastIndexOf(': ') + 2).replace(/\.$/, '').split(', ');
    const open = gatewayRows().filter((l) => status(l) !== 'covered').map(opName);
    for (const op of listed) {
      expect(open, `${op} is listed but covered`).toContain(op);
    }
    for (const [op] of [...poolRows, ...snapshotRows]) {
      expect(listed, op).not.toContain(op);
    }
    const missing = listed.filter((op) => gatewayRows().some((l) => opName(l) === op && status(l) === 'missing'));
    expect(item[0]).toContain(`${listed.length} operations (${missing.length} missing, ${listed.length - missing.length} partial)`);
  });

  it('the Total line is the sum of the area lines', () => {
    const header = '| Area (service) | Operations | covered | partial | missing | not-UI | blocked: integration |';
    const start = matrix.indexOf(header);
    expect(start).toBeGreaterThanOrEqual(0);
    const end = matrix.findIndex((line, i) => i > start && line.startsWith('| **Total** |'));
    expect(end).toBeGreaterThan(start + 1);
    const cells = (line: string) =>
      line
        .split('|')
        .map((cell) => cell.trim())
        .filter(Boolean)
        .slice(1)
        .map((cell) => Number(cell.replace(/\*\*/g, '')));
    const sums = [0, 0, 0, 0, 0, 0];
    for (const line of matrix.slice(start + 2, end)) {
      cells(line).forEach((value, i) => {
        sums[i] += value;
      });
    }
    expect(cells(matrix[end])).toEqual(sums);
  });

  it('names files that exist', () => {
    expect(fs.existsSync(path.resolve(process.cwd(), 'src/app/(dashboard)/networking/ipam/page.tsx')), ipamPage).toBe(true);
    expect(fs.existsSync(path.resolve(process.cwd(), 'e2e/real-server/ipam.spec.ts')), ipamSpec).toBe(true);
  });
});
