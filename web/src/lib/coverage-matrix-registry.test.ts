// @vitest-environment node
import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { webPath } from './web-path';

const lines = fs
  .readFileSync(path.resolve(process.cwd(), '..', 'docs', 'ui', 'coverage-matrix.md'), 'utf8')
  .split('\n');

const page = '`/compute/registry`';
const ctl = '`Registry.svelte`';
const spec = '`registry-seeded.spec.ts`';

// Row #2063 (epic #1665 slice 26): each operation has its web page, its
// platformctl view and its real-server spec.
const rows: Array<[string, string]> = [
  ['List', '`GET /compute/images`; tags `GET /v2/{name:.+}/tags/list`'],
  ['Inspect', '`GET /compute/images/{repository:.+}`'],
  ['Delete', '`DELETE /v2/{name:.+}/manifests/{reference}`'],
  ['Status', '`GET /compute/images/status`'],
];

describe('coverage matrix: RegistryService', () => {
  it('lists each slice-26 operation as covered with its platformctl view', () => {
    for (const [op, route] of rows) {
      const want = `| \`RegistryService.${op}\` | ${route} | ${page} | ${ctl} | ${spec} | covered |`;
      expect(lines.filter((l) => l === want), op).toHaveLength(1);
    }
    const open = lines.filter(
      (l) =>
        l.startsWith('| `RegistryService.') && (l.endsWith('| partial |') || l.endsWith('| missing |')),
    );
    expect(open).toEqual([]);
  });

  it('names files that exist', () => {
    expect(fs.existsSync(webPath('e2e/real-server/registry-seeded.spec.ts'))).toBe(true);
    const view = path.resolve(
      process.cwd(),
      '..',
      'cmd',
      'platformctl',
      'frontend',
      'src',
      'views',
      'Registry.svelte',
    );
    expect(fs.existsSync(view), view).toBe(true);
  });
});
