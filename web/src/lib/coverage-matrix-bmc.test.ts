// @vitest-environment node
import fs from 'node:fs'
import path from 'node:path'
import { describe, expect, it } from 'vitest'

// #2430: the BMC page #2198 shipped (#2039 scope) names the real-server spec,
// and the status summary and proposed slices count its rows.

const matrix = fs
  .readFileSync(path.resolve(process.cwd(), '..', 'docs', 'ui', 'coverage-matrix.md'), 'utf8')
  .split('\n')

const page = '`(dashboard)/devices/bmc/page.tsx`'
const spec = '`real-server/bmc.spec.ts`'
const base = '/bmc/{profileID:[0-9]+}'

const coveredRows: Array<[string, string]> = [
  ['PowerOn', `POST ${base}/power`],
  ['PowerOff', `POST ${base}/power`],
  ['PowerReset', `POST ${base}/power`],
  ['PowerCycle', `POST ${base}/power`],
  ['PowerStatus', `GET ${base}/power`],
  ['SetBootDevice', `POST ${base}/boot-device`],
  ['GetBootDevice', `GET ${base}/boot-device`],
  ['MountISO', `POST ${base}/virtual-media`],
  ['UnmountISO', `DELETE ${base}/virtual-media`],
  ['VirtualMediaStatus', `GET ${base}/virtual-media`],
  ['GetSensors', `GET ${base}/sensors`],
  ['GetSystemInfo', `GET ${base}/system-info`],
  ['Provision', `POST ${base}/provision`],
  ['ProvisionStatus', `GET ${base}/provision`],
  ['GetWebCertificate', `GET ${base}/cert`],
]

// #2039 slice 2: the five IPMI user operations the BMC page adds. The
// certificate writes EnrollBMC, ReplaceWebCertificate and RestoreFactoryCert
// move the BMC trust (#2040) and are covered.
const userRows: Array<[string, string]> = [
  ['ListUsers', `GET ${base}/users`],
  ['CreateUser', `POST ${base}/users`],
  ['DeleteUser', `DELETE ${base}/users/{slot:[0-9]+}`],
  ['SetUserPassword', `PUT ${base}/users/{slot:[0-9]+}/password`],
  ['SetUserPrivilege', `PUT ${base}/users/{slot:[0-9]+}/privilege`],
]

// #2039: the platformctl BMC view performs the 15 row operations through the
// desktop daemon's BMC binding; the user operations have no platformctl view.
const desktopView = '`BMC.svelte`'

function rowFor(op: string, route: string, platformctl = '-'): string {
  return `| \`BMCService.${op}\` | \`${route}\` | ${page} | ${platformctl} | ${spec} | covered |`
}

describe('coverage matrix: BMCService (#2039 scope, #2430)', () => {
  it('lists the 15 row #2039 operations as covered by the real-server BMC spec and the platformctl BMC view', () => {
    expect(coveredRows).toHaveLength(15)
    for (const [op, route] of coveredRows) {
      expect(matrix.filter((line) => line === rowFor(op, route, desktopView)), op).toHaveLength(1)
    }
  })

  it('lists the five BMC user operations as covered by the real-server BMC spec', () => {
    for (const [op, route] of userRows) {
      expect(matrix.filter((line) => line === rowFor(op, route)), op).toHaveLength(1)
    }
  })

  it('lists ReplaceWebCertificate as covered by the real-server BMC spec (#2040)', () => {
    const row = rowFor('ReplaceWebCertificate', `PUT ${base}/cert`)
    expect(matrix.filter((line) => line === row)).toHaveLength(1)
  })

  it('lists RestoreFactoryCert as covered by the real-server BMC spec (#2040)', () => {
    const row = rowFor('RestoreFactoryCert', `POST ${base}/cert/restore`)
    expect(matrix.filter((line) => line === row)).toHaveLength(1)
  })

  it('lists EnrollBMC as covered by the real-server BMC spec (#2040)', () => {
    const row = rowFor('EnrollBMC', `POST ${base}/enroll`)
    expect(matrix.filter((line) => line === row)).toHaveLength(1)
  })

  it('lists EnableUser and DisableUser as covered by the real-server BMC spec (#2040)', () => {
    for (const [op, route] of [
      ['EnableUser', `POST ${base}/users/{slot}/enable`],
      ['DisableUser', `POST ${base}/users/{slot}/disable`],
    ] as const) {
      expect(matrix.filter((line) => line === rowFor(op, route)), op).toHaveLength(1)
    }
    const slice = matrix.filter((line) => line.startsWith('3. **BMCService (2/2)'))
    expect(slice).toHaveLength(1)
    expect(slice[0]).toContain('0 operations left')
  })

  it('counts the BMCService rows in the status summary', () => {
    const rows = matrix.filter((line) => line.startsWith('| `BMCService.'))
    const covered = rows.filter((line) => line.endsWith('| covered |')).length
    const partial = rows.filter((line) => line.endsWith('| partial |')).length
    const missing = rows.filter((line) => line.endsWith('| missing |')).length
    const summary = `| BMCService | ${rows.length} | ${covered} | ${partial} | ${missing} | 0 | 0 |`
    expect(summary).toBe('| BMCService | 25 | 25 | 0 | 0 | 0 | 0 |')
    expect(matrix.filter((line) => line === summary)).toHaveLength(1)
  })

  it('lists the second BMC slice as the only BMC work left', () => {
    const slice = matrix.filter((line) => line.startsWith('2. **BMCService (1/2)'))
    expect(slice).toHaveLength(1)
    expect(slice[0]).toContain('0 operations left')
  })

  it('names files that exist', () => {
    const bmcPage = path.resolve(process.cwd(), 'src/app/(dashboard)/devices/bmc/page.tsx')
    expect(fs.existsSync(bmcPage), 'src/app/(dashboard)/devices/bmc/page.tsx').toBe(true)
    const bmcSpec = path.resolve(process.cwd(), 'e2e/real-server/bmc.spec.ts')
    expect(fs.existsSync(bmcSpec), 'e2e/real-server/bmc.spec.ts').toBe(true)
    const bmcView = path.resolve(process.cwd(), '..', 'cmd/platformctl/frontend/src/views/BMC.svelte')
    expect(fs.existsSync(bmcView), 'cmd/platformctl/frontend/src/views/BMC.svelte').toBe(true)
  })
})
