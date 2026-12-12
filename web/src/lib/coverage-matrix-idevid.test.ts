// @vitest-environment node
import fs from 'node:fs'
import path from 'node:path'
import { describe, expect, it } from 'vitest'

// #2055: every IDevIDService operation of slice 18 names its page and the
// real-server spec that visits it.

const matrix = fs
  .readFileSync(path.resolve(process.cwd(), '..', 'docs', 'ui', 'coverage-matrix.md'), 'utf8')
  .split('\n')

const iakPage = '`(dashboard)/devices/idevid/iak/page.tsx`'
const iakSpec = '`real-server/idevid-iak.spec.ts`'
const identityPage = '`(dashboard)/devices/idevid/identity/page.tsx`'
const identitySpec = '`real-server/idevid-identity.spec.ts`'
// cmd/platformctl/frontend/src/views/Identity.svelte, over the IDevID binding.
const desktopView = '`Identity.svelte`'

const sliceRows: Array<[string, string, string, string]> = [
  ['GenerateIAK', 'POST /iak/generate', iakPage, iakSpec],
  ['HasIAK', 'GET /iak/exists', iakPage, iakSpec],
  ['DeleteIAK', 'DELETE /iak', iakPage, iakSpec],
  ['CreateIAKCSR', 'POST /iak/csr', iakPage, iakSpec],
  ['InstallIAKCertificate', 'POST /iak/certificate', iakPage, iakSpec],
  ['DeleteIAKCertificate', 'DELETE /iak/certificate', iakPage, iakSpec],
  ['HasIDevID', 'GET /exists', identityPage, identitySpec],
  ['InstallIDevIDCertificate', 'POST /certificate', identityPage, identitySpec],
  ['GetDeviceAttributes', 'GET /attributes', identityPage, identitySpec],
  ['FlushTransientContexts', 'POST /flush', identityPage, identitySpec],
  ['ActivateCredential', 'POST /activate-credential', identityPage, identitySpec],
  ['CreateLDevID', 'POST /ldevid', identityPage, identitySpec],
]

function rowsOf(op: string): string[] {
  return matrix.filter((line) => line.startsWith(`| \`IDevIDService.${op}\` |`))
}

describe('coverage matrix: IDevIDService', () => {
  it('marks the twelve #2055 operations covered with their page and real-server spec', () => {
    for (const [op, route, page, spec] of sliceRows) {
      const rows = rowsOf(op)
      expect(rows, op).toHaveLength(1)
      const cells = rows[0].split(' | ')
      expect(cells[1], op).toBe(`\`${route}\``)
      expect(cells[2], op).toContain(page)
      expect(cells[4], op).toContain(spec)
      expect(rows[0].endsWith('| covered |'), op).toBe(true)
    }
  })

  it('pins the CreateLDevID row to the identity page and spec', () => {
    expect(
      matrix.filter(
        (line) =>
          line ===
          `| \`IDevIDService.CreateLDevID\` | \`POST /ldevid\` | ${identityPage} | ${desktopView} | ${identitySpec} | covered |`,
      ),
    ).toHaveLength(1)
  })

  it('names the desktop Identity view in the platformctl column of the #2055 operations it offers', () => {
    for (const [op] of sliceRows) {
      const cells = rowsOf(op)[0].split(' | ')
      // The daemon refuses DeleteIAK on every transport, so the desktop
      // view ships no control for it.
      expect(cells[3], op).toBe(op === 'DeleteIAK' ? '-' : desktopView)
    }
  })

  it('leaves no IDevIDService operation partial or missing', () => {
    const open = matrix.filter(
      (line) =>
        line.startsWith('| `IDevIDService.') && (line.endsWith('| partial |') || line.endsWith('| missing |')),
    )
    expect(open).toEqual([])
  })

  it('counts IDevIDService as 20 covered, none missing', () => {
    expect(matrix.filter((line) => line === '| IDevIDService | 20 | 20 | 0 | 0 | 0 | 0 |')).toHaveLength(1)
  })

  it('names files that exist', () => {
    const iakPageFile = path.resolve(process.cwd(), 'src/app/(dashboard)/devices/idevid/iak/page.tsx')
    expect(fs.existsSync(iakPageFile), 'src/app/(dashboard)/devices/idevid/iak/page.tsx').toBe(true)
    const identityPageFile = path.resolve(process.cwd(), 'src/app/(dashboard)/devices/idevid/identity/page.tsx')
    expect(fs.existsSync(identityPageFile), 'src/app/(dashboard)/devices/idevid/identity/page.tsx').toBe(true)
    const iakSpecFile = path.resolve(process.cwd(), 'e2e/real-server/idevid-iak.spec.ts')
    expect(fs.existsSync(iakSpecFile), 'e2e/real-server/idevid-iak.spec.ts').toBe(true)
    const identitySpecFile = path.resolve(process.cwd(), 'e2e/real-server/idevid-identity.spec.ts')
    expect(fs.existsSync(identitySpecFile), 'e2e/real-server/idevid-identity.spec.ts').toBe(true)
  })

  it('says slice 18 has no operations left', () => {
    const slice = matrix.filter((line) => line.startsWith('18. **IDevIDService'))
    expect(slice).toHaveLength(1)
    expect(slice[0]).toContain('0 operations left')
    expect(slice[0]).not.toContain('missing')
    expect(slice[0]).toContain('CreateLDevID')
  })
})
