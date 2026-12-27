/**
 * The SDK reference (docs/api/sdk-javascript.md) documents every SDN
 * network-zone method of SDNService, its route and its sdn-zones.ts types
 * (#3297).
 */

import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { SDNService } from '../sdn-service.js';

const reference = readFileSync(
  resolve(dirname(fileURLToPath(import.meta.url)), '../../../../../docs/api/sdk-javascript.md'),
  'utf8'
);

function zoneSection(): string {
  const start = reference.indexOf('### SDN Network Zones');
  expect(start, 'the reference has an SDN Network Zones section').toBeGreaterThanOrEqual(0);
  const next = reference.slice(start + 1).search(/\n##+ /);
  return next < 0 ? reference.slice(start) : reference.slice(start, start + 1 + next);
}

describe('SDK reference: SDN network zones', () => {
  it('names every zone method SDNService exposes', () => {
    const methods = Object.getOwnPropertyNames(SDNService.prototype).filter((name) =>
      name.includes('NetworkZone')
    );
    expect(methods.sort()).toEqual([
      'createNetworkZone',
      'deleteNetworkZone',
      'listNetworkZones',
      'updateNetworkZone',
    ]);
    const section = zoneSection();
    for (const method of methods) {
      expect(section, method).toContain(`\`${method}(`);
    }
  });

  it('names the routes and the sdn-zones.ts types', () => {
    const section = zoneSection();
    for (const text of [
      'GET /api/v1/sdn/zones',
      'POST /api/v1/sdn/zones',
      'PUT /api/v1/sdn/zones/{name}',
      'DELETE /api/v1/sdn/zones/{name}',
      'ListNetworkZonesRequest',
      'ListNetworkZonesResponse',
      'CreateNetworkZoneRequest',
      'UpdateNetworkZoneRequest',
      'NetworkZone`',
      'NetworkZoneDeleteResponse',
      'sdn-zones.ts',
    ]) {
      expect(section, text).toContain(text);
    }
  });
});
