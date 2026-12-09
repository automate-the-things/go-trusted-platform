// @vitest-environment node
import fs from 'node:fs'
import path from 'node:path'
import { describe, expect, it } from 'vitest'

// #2062: every PXEService operation names its page and the real-server spec.
// The real-server test daemon has no PXE section, so the spec runs the device
// flow only when the server offers PXE: those rows read gated-off (plan Q2).

const matrix = fs
  .readFileSync(path.resolve(process.cwd(), '..', 'docs', 'ui', 'coverage-matrix.md'), 'utf8')
  .split('\n')

const page = '`(dashboard)/networking/pxe/page.tsx`'
const spec = '`real-server/pxe.spec.ts`'
// Tenant 16:39Z ruling 1: while no shipped daemon serves PXE (docs/SPEC.md:82:
// platformd builds its PXE service with no backend and gatewayd refuses
// ServicePXE), every PXE row reads gated-off: not covered, not blocked.
const gatedOff =
  'gated-off: no shipped daemon serves PXE (platformd has no PXE backend, gatewayd refuses `ServicePXE`), so the real-server test daemon has no PXE section'

const detailPage = '`(dashboard)/networking/pxe/devices/[mac]/page.tsx`'
const dialogPages = `${page} (device dialog)<br>${detailPage}`

// [operation, route, pages, note after the reason]
const gatedRows: Array<[string, string, string, string]> = [
  ['RegisterDevice', 'POST /devices', page, ' (`networking.spec.ts` only displays devices)'],
  ['GetDevice', 'GET /devices/{id}', page, ''],
  ['GetDeviceByMAC', 'GET /devices/mac/{mac}', page, ''],
  ['ListDevices', 'GET /devices', page, ' (`networking.spec.ts` lists devices from a mocked server only)'],
  ['RemoveDevice', 'DELETE /devices/{id}', page, ''],
  ['UpdateState', 'PUT /devices/{id}/state', dialogPages, ' (the spec moves state through the SDK, not the set-state control)'],
  ['SetDeviceEnrolled', 'POST /devices/{id}/enrolled', dialogPages, ''],
  ['Authorize', 'POST /devices/{id}/authorize', page, ''],
  ['Quarantine', 'POST /devices/{id}/quarantine', page, ''],
  ['Retry', 'POST /devices/{id}/retry', page, ''],
  ['GetEvents', 'GET /devices/{id}/events', page, ''],
  ['GetStatus', 'GET /status', page, ' (`networking.spec.ts` shows status from a mocked server only)'],
  ['StartService', 'POST /start', page, ''],
  ['StopService', 'POST /stop', page, ''],
]

describe('coverage matrix: PXEService', () => {
  it('lists every page operation as gated-off by the real-server PXE spec', () => {
    for (const [op, route, pages, note] of gatedRows) {
      const row = `| \`PXEService.${op}\` | \`${route}\` | ${pages} | - | ${spec} | ${gatedOff}${note} |`
      expect(matrix.filter((line) => line === row), op).toHaveLength(1)
    }
  })

  it('claims no PXEService operation covered, blocked, partial or missing', () => {
    const open = matrix.filter(
      (line) =>
        line.startsWith('| `PXEService.') &&
        // operation rows only, not the spot-check log at the end of the file
        /^\| `PXEService\.\w+` \| `(GET|POST|PUT|DELETE) /.test(line) &&
        !line.includes('| gated-off: ') &&
        !line.includes('| not-UI: '),
    )
    expect(open).toEqual([])
    expect(matrix.filter((line) => line.startsWith('| `PXEService.') && line.includes('blocked'))).toEqual([])
  })

  it('counts the gated-off rows as partial in the status summary', () => {
    expect(matrix.filter((line) => line === '| PXEService | 15 | 0 | 14 | 0 | 1 | 0 |')).toHaveLength(1)
    expect(
      matrix.filter((line) => line === '| **Total** | **532** | **321** | **47** | **76** | **54** | **34** |'),
    ).toHaveLength(1)
  })

  // Tenant 16:39Z ruling 2: WebhookComplete is not a UI operation; its row
  // says why in one line.
  it('lists the install webhook as not-UI: a server-to-server callback', () => {
    const row =
      '| `PXEService.WebhookComplete` | `POST /webhook/complete` | - | - | - | not-UI: a server-to-server callback (the installer on the booting machine reports completion), not an operator action |'
    expect(matrix.filter((line) => line === row)).toHaveLength(1)
  })

  it('names files that exist', () => {
    expect(fs.existsSync(path.resolve(process.cwd(), 'src/app/(dashboard)/networking/pxe/page.tsx'))).toBe(true)
    expect(fs.existsSync(path.resolve(process.cwd(), 'src/components/features/pxe/pxe-device-dialog.tsx'))).toBe(true)
    expect(fs.existsSync(path.resolve(process.cwd(), 'e2e/real-server/pxe.spec.ts'))).toBe(true)
  })
})
