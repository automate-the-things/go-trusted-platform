/**
 * Unit check of capability-sweep.ts (#2033 slice 8, epic #1665), without a
 * browser or a server. Run from web/:
 *   node e2e/real-server/fixtures/capability-sweep.check.ts
 * (Node strips the types.) Exits non-zero on the first failure.
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

// A computed specifier: tsc (the web typecheck) does not resolve it, so the
// `.ts` extension Node needs is not a TS5097 error there.
const modPath = path.join(import.meta.dirname, 'capability-sweep.ts');
const sweep: typeof import('./capability-sweep') = await import(modPath);

// staticDashboardRoutes: every page.tsx under the dashboard group, as its URL,
// route groups dropped, dynamic segments skipped, sorted.
const root = fs.mkdtempSync(path.join(os.tmpdir(), 'capability-sweep-'));
function page(rel: string): void {
  const dir = path.join(root, rel);
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'page.tsx'), '');
}
page('storage/kv');
page('devices');
page('devices/[id]');
page('devices/[id]/edit');
page('(group)/tpm/status');
page('attestation');
fs.mkdirSync(path.join(root, 'empty'), { recursive: true });
fs.writeFileSync(path.join(root, 'devices', 'device-table.tsx'), '');
try {
  assert.deepEqual(sweep.staticDashboardRoutes(root), ['/attestation', '/devices', '/storage/kv', '/tpm/status']);
} finally {
  fs.rmSync(root, { recursive: true, force: true });
}

// The real dashboard has the pages the sweep must visit and no dynamic one.
const real = sweep.staticDashboardRoutes(path.join(import.meta.dirname, '..', '..', '..', 'src', 'app', '(dashboard)'));
for (const want of ['/storage/kv', '/networking/dns', '/devices', '/tpm/status']) {
  assert.ok(real.includes(want), `the dashboard routes include ${want}`);
}
assert.ok(real.every((r) => !r.includes('[') && !r.includes('(')), 'no dynamic segment or route group in a route');

// gateMismatch: undefined when the control agrees with the daemon.
const caps = [
  { op: 'POST /api/v1/dns/zones', enabled: true },
  { op: 'POST /api/v1/quicbaas/kv', enabled: false, reason: 'blocked: integration' },
];
const on = { op: 'POST /api/v1/dns/zones', enabled: 'true', disabled: false, title: null, integrationGap: false };
assert.equal(sweep.gateMismatch(caps, on), undefined, 'an enabled control on an enabled op agrees');
// An enabled op leaves the control's own disabled state alone (a form not filled in).
assert.equal(sweep.gateMismatch(caps, { ...on, disabled: true }), undefined, 'Gated does not own an enabled control');
assert.match(
  sweep.gateMismatch(caps, { ...on, enabled: 'false', disabled: true, title: 'x' }) ?? '',
  /data-capability-enabled false, the server answers true/,
);

const off = { op: 'POST /api/v1/quicbaas/kv', enabled: 'false', disabled: true, title: 'blocked: integration', integrationGap: false };
assert.equal(sweep.gateMismatch(caps, off), undefined, 'a disabled control with the reason agrees');
assert.match(sweep.gateMismatch(caps, { ...off, enabled: 'true' }) ?? '', /data-capability-enabled true/);
assert.match(sweep.gateMismatch(caps, { ...off, disabled: false }) ?? '', /not disabled/);
assert.match(sweep.gateMismatch(caps, { ...off, title: 'other' }) ?? '', /title "other", the server's reason "blocked: integration"/);

// An op the daemon does not list reads as not offered.
const unlisted = { op: 'POST /api/v1/nowhere', enabled: 'false', disabled: true, title: sweep.NOT_OFFERED_REASON, integrationGap: false };
assert.equal(sweep.gateMismatch(caps, unlisted), undefined, 'an unlisted op is disabled as not offered');
assert.match(sweep.gateMismatch(caps, { ...unlisted, title: 'x' }) ?? '', /not offered by this server/);

// A page-held integration gap is disabled with its own reason whatever the server answers.
const gap = { ...on, enabled: 'false', disabled: true, title: 'no backend', integrationGap: true };
assert.equal(sweep.gateMismatch(caps, gap), undefined, 'an integration gap is off with its own reason');
assert.match(sweep.gateMismatch(caps, { ...gap, title: null }) ?? '', /integration gap/);
assert.match(sweep.gateMismatch(caps, { ...gap, enabled: 'true' }) ?? '', /integration gap/);

// A control still waiting on the capabilities read never agrees.
assert.match(
  sweep.gateMismatch(caps, { ...off, title: sweep.LOADING_REASON }) ?? '',
  /checking server capabilities/,
);

console.log('capability-sweep check: ok');
