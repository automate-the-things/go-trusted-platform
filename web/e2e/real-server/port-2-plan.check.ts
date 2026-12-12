/**
 * Unit check of part 2 of the real-server ports (#2036), without a browser or
 * a server:
 *
 *   node web/e2e/real-server/port-2-plan.check.ts
 *
 * (Node strips the types.) The four mocked part-2 specs (ntp, overlay,
 * provisioning, registry) are deleted, their four ports run with no route
 * mock or mock import, and docs/plans/1665-port-2.md names each port and
 * lists every mocked case as ported, covered by a component test, or a gap.
 * Every `web/e2e/real-server/<spec>:<line>` the ledger gives is a `test(`
 * line and every `web/src/...test.tsx:<line>` an `it(` line.
 * Exits non-zero on the first failure.
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.join(import.meta.dirname, '..', '..', '..');

for (const name of ['ntp', 'overlay', 'provisioning', 'registry']) {
  assert.ok(
    !fs.existsSync(path.join(import.meta.dirname, '..', `${name}.spec.ts`)),
    `web/e2e/${name}.spec.ts (mocked) is deleted; its port replaces it`,
  );
}

const plan = fs.readFileSync(path.join(root, 'docs', 'plans', '1665-port-2.md'), 'utf8');

const ports = ['ntp', 'overlay-vteps', 'provisioning-sessions', 'registry-seeded'];
for (const name of ports) {
  const file = `${name}.spec.ts`;
  const spec = fs.readFileSync(path.join(import.meta.dirname, file), 'utf8');
  assert.ok(!spec.includes('page.route('), `${file} names no page.route(`);
  assert.ok(!spec.includes('route.fulfill'), `${file} names no route.fulfill`);
  assert.ok(
    !/from\s*'[^']*(api-mock|dashboard-api-mocks|device-api-mock)[^']*'/.test(spec),
    `${file} imports no API mock helper`,
  );
  assert.ok(plan.includes(`web/e2e/real-server/${file}`), `plan names ${file}`);
}

const lineOf = (file: string, line: number): string =>
  fs.readFileSync(path.join(root, file), 'utf8').split('\n')[line - 1] ?? '';

let portRefs = 0;
for (const m of plan.matchAll(/(web\/e2e\/real-server\/[\w.-]+\.spec\.ts):(\d+)/g)) {
  portRefs++;
  assert.match(lineOf(m[1], Number(m[2])), /^\s*test\(/, `${m[1]}:${m[2]} is a test( line`);
}
assert.ok(portRefs > 0, 'plan gives port spec lines');

let unitRefs = 0;
for (const m of plan.matchAll(/(web\/src\/[^\s`:]+\.test\.tsx?):(\d+)/g)) {
  unitRefs++;
  assert.match(lineOf(m[1], Number(m[2])), /^\s*it\(/, `${m[1]}:${m[2]} is an it( line`);
}
assert.ok(unitRefs > 0, 'plan gives component test lines');

const gapsAt = plan.indexOf('## Gaps for the route audit');
assert.ok(gapsAt >= 0, 'plan has the "Gaps for the route audit" section');

console.log('port-2-plan.check: ok');
