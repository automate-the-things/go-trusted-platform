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
// Blocked, not only untested: no shipped daemon serves PXE writes (Codex
// review, docs/SPEC.md:82). platformd builds its PXE service with no backend
// and gatewayd refuses ServicePXE, so a configured server answers
// SERVICE_NOT_CONFIGURED and the real-server spec stays gated off.
const gatedOff =
  'gated-off: blocked, no shipped daemon serves PXE (platformd has no PXE backend, gatewayd refuses `ServicePXE`), so the real-server test daemon has no PXE section'

const gatedRows: Array<[string, string]> = [
  ['GetDevice', 'GET /devices/{id}'],
  ['GetDeviceByMAC', 'GET /devices/mac/{mac}'],
  ['RemoveDevice', 'DELETE /devices/{id}'],
  ['Authorize', 'POST /devices/{id}/authorize'],
  ['Quarantine', 'POST /devices/{id}/quarantine'],
  ['Retry', 'POST /devices/{id}/retry'],
  ['GetEvents', 'GET /devices/{id}/events'],
  ['StartService', 'POST /start'],
  ['StopService', 'POST /stop'],
]

const detailPage = '`(dashboard)/networking/pxe/devices/[mac]/page.tsx`'
const partialRows: Array<[string, string, string]> = [
  [
    'UpdateState',
    'PUT /devices/{id}/state',
    'partial: no spec drives the set-state control (`real-server/pxe.spec.ts` moves state through the SDK only)',
  ],
  ['SetDeviceEnrolled', 'POST /devices/{id}/enrolled', 'partial: no spec drives the mark-enrolled control'],
]

const coveredRows: Array<[string, string]> = [
  ['ListDevices', 'GET /devices'],
  ['GetStatus', 'GET /status'],
]

describe('coverage matrix: PXEService', () => {
  it('lists the page operations as gated-off by the real-server PXE spec', () => {
    for (const [op, route] of gatedRows) {
      const row = `| \`PXEService.${op}\` | \`${route}\` | ${page} | - | ${spec} | ${gatedOff} |`
      expect(matrix.filter((line) => line === row), op).toHaveLength(1)
    }
  })

  it('lists register as gated-off: the networking spec only displays devices', () => {
    const row = `| \`PXEService.RegisterDevice\` | \`POST /devices\` | ${page} | - | ${spec} | ${gatedOff} (\`networking.spec.ts\` only displays devices) |`
    expect(matrix.filter((line) => line === row)).toHaveLength(1)
  })

  it('lists the dialog and detail-page state controls as partial', () => {
    for (const [op, route, status] of partialRows) {
      const row = `| \`PXEService.${op}\` | \`${route}\` | ${page} (device dialog)<br>${detailPage} | - | - | ${status} |`
      expect(matrix.filter((line) => line === row), op).toHaveLength(1)
    }
  })

  it('keeps list and status covered by the networking spec', () => {
    for (const [op, route] of coveredRows) {
      const row = `| \`PXEService.${op}\` | \`${route}\` | ${page} | - | \`networking.spec.ts\` | covered |`
      expect(matrix.filter((line) => line === row), op).toHaveLength(1)
    }
  })

  it('lists the install webhook as not-UI', () => {
    const row =
      '| `PXEService.WebhookComplete` | `POST /webhook/complete` | - | - | - | not-UI: called by the booting machine |'
    expect(matrix.filter((line) => line === row)).toHaveLength(1)
  })

  it('leaves no PXEService operation partial or missing', () => {
    const open = matrix.filter(
      (line) => line.startsWith('| `PXEService.') && (line.endsWith('| partial |') || line.endsWith('| missing |')),
    )
    expect(open).toEqual([])
  })

  it('counts the gated-off rows as partial in the status summary', () => {
    expect(matrix.filter((line) => line === '| PXEService | 15 | 2 | 12 | 0 | 1 | 0 |')).toHaveLength(1)
    expect(
      matrix.filter((line) => line === '| **Total** | **532** | **311** | **53** | **80** | **54** | **34** |'),
    ).toHaveLength(1)
  })

  it('names files that exist', () => {
    expect(fs.existsSync(path.resolve(process.cwd(), 'src/app/(dashboard)/networking/pxe/page.tsx'))).toBe(true)
    expect(fs.existsSync(path.resolve(process.cwd(), 'src/components/features/pxe/pxe-device-dialog.tsx'))).toBe(true)
    expect(fs.existsSync(path.resolve(process.cwd(), 'e2e/real-server/pxe.spec.ts'))).toBe(true)
  })
})
