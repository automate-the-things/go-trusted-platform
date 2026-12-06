import fs from 'node:fs'
import path from 'node:path'
import { describe, expect, it } from 'vitest'

import { webPath } from './web-path'

// #2071: the vTPM template list, create, delete, detail and clone operations name the
// templates page and the real-server templates spec.

const matrix = fs
  .readFileSync(path.resolve(process.cwd(), '..', 'docs', 'ui', 'coverage-matrix.md'), 'utf8')
  .split('\n')

const templatesPage = '`(dashboard)/devices/vtpm/templates/page.tsx`'
const templatesSpec = '`real-server/vtpm-templates.spec.ts`'

const templateRows: [string, string][] = [
  ['CreateTemplate', 'POST /templates'],
  ['DeleteTemplate', 'DELETE /templates/{id}'],
  ['ListTemplates', 'GET /templates'],
  ['GetTemplate', 'GET /templates/{id}'],
  ['CloneTemplate', 'POST /templates/{id}/clone'],
]

function rowFor(op: string, route: string, page: string, spec: string): string {
  return `| \`VTPMService.${op}\` | \`${route}\` | ${page} | - | ${spec} | covered |`
}

describe('coverage matrix: VTPMService templates', () => {
  it('lists the templates page operations as covered by the real-server templates spec', () => {
    for (const [op, route] of templateRows) {
      expect(matrix.filter((line) => line === rowFor(op, route, templatesPage, templatesSpec)), op).toHaveLength(1)
    }
  })

  it('names files that exist', () => {
    for (const file of [
      'src/app/(dashboard)/devices/vtpm/templates/page.tsx',
      'e2e/real-server/vtpm-templates.spec.ts',
      'src/app/(dashboard)/devices/vtpm/page.tsx',
      'e2e/real-server/vtpm-bundle-import.spec.ts',
    ]) {
      expect(fs.existsSync(webPath(file)), file).toBe(true)
    }
  })

  it('lists ImportBundle as covered by the real-server import spec', () => {
    const row = rowFor(
      'ImportBundle',
      'POST /bundles/import',
      '`(dashboard)/devices/vtpm/page.tsx`',
      '`real-server/vtpm-bundle-import.spec.ts`',
    )
    expect(matrix.filter((line) => line === row)).toHaveLength(1)
    expect(matrix.filter((line) => line.startsWith('| `VTPMService.ImportBundle` |'))).toHaveLength(1)
  })

  it('says slice 34 has no operations left', () => {
    const item = matrix.filter((line) => line.startsWith('34. **VTPMService'))
    expect(item).toHaveLength(1)
    expect(item[0]).toContain('0 operations left')
  })
})
