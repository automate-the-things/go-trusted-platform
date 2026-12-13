/**
 * Unit tests for the two PXE device routes whose client and server had drifted.
 *
 * `pkg/webservice/v1/rest/pxe/router.go` serves `GET /pxe/devices/mac/{mac}`
 * and `PUT /pxe/devices/{id}/state`; the client used to request
 * `/devices/by-mac/{mac}` and to POST the state update, so both calls 404'd.
 * A wrong verb and a missing route are indistinguishable from the outside —
 * mux answers a POST to a PUT-only path with 404, not 405 — so these tests
 * pin the verb as tightly as the path (docs/ipxe/api.md §Device routes).
 */

import { describe, it, expect, vi, beforeEach } from 'vitest';
import { PXEService } from '../pxe-service.js';
import type { ApiClient } from '../../client/api-client.js';
import type { UpdatePXEStateRequest } from '../../types/pxe.js';

function createMockApiClient(): ApiClient {
  return {
    get: vi.fn(),
    post: vi.fn(),
    put: vi.fn(),
    patch: vi.fn(),
    delete: vi.fn(),
    head: vi.fn(),
    options: vi.fn(),
    fetch: vi.fn(),
    baseUrl: 'https://api.example.com',
  } as unknown as ApiClient;
}

describe('PXEService device routes', () => {
  let service: PXEService;
  let mockClient: ApiClient;

  beforeEach(() => {
    mockClient = createMockApiClient();
    service = new PXEService(mockClient);
  });

  describe('getDeviceByMAC', () => {
    it('gets the served /devices/mac/{mac} path, not the /devices/by-mac alias', async () => {
      vi.mocked(mockClient.get).mockResolvedValue({ success: true, data: { device: { id: '7' } } });

      const result = await service.getDeviceByMAC('aa:bb:cc:dd:ee:ff');

      expect(result.success).toBe(true);
      expect(mockClient.get).toHaveBeenCalledTimes(1);
      expect(mockClient.get).toHaveBeenCalledWith('/v1/pxe/devices/mac/aa%3Abb%3Acc%3Add%3Aee%3Aff');
      expect(vi.mocked(mockClient.get).mock.calls[0]?.[0]).not.toContain('/by-mac/');
    });

    it('propagates a transport error unchanged', async () => {
      const failure = new Error('404 Not Found: pxe: no device with that MAC');
      vi.mocked(mockClient.get).mockRejectedValue(failure);

      await expect(service.getDeviceByMAC('aa:bb:cc:dd:ee:ff')).rejects.toBe(failure);
      expect(mockClient.get).toHaveBeenCalledWith('/v1/pxe/devices/mac/aa%3Abb%3Acc%3Add%3Aee%3Aff');
    });
  });

  describe('listDevices', () => {
    it('sends the query names the server reads: state, mac_address, vlan, limit, offset', async () => {
      vi.mocked(mockClient.get).mockResolvedValue({ success: true, data: { devices: [] } });

      await service.listDevices({
        filter: { state: 'DISCOVERED', macAddress: '02:00:00:00:00:01', vlan: 10, limit: 20, offset: 40 },
      });

      expect(mockClient.get).toHaveBeenCalledTimes(1);
      const url = vi.mocked(mockClient.get).mock.calls[0]?.[0] ?? '';
      const [path, query = ''] = url.split('?');
      expect(path).toBe('/v1/pxe/devices');
      const params = new URLSearchParams(query);
      expect(Object.fromEntries(params.entries())).toEqual({
        state: 'DISCOVERED',
        mac_address: '02:00:00:00:00:01',
        vlan: '10',
        limit: '20',
        offset: '40',
      });
      expect(params.has('page')).toBe(false);
      expect(params.has('macAddress')).toBe(false);
    });

    // The server's MAC strings are lowercase (net.HardwareAddr.String());
    // a mixed-case full address or prefix still has to find the device.
    it.each([
      ['AA:BB:CC:DD:EE:0F', 'aa:bb:cc:dd:ee:0f'],
      ['Aa:bB:Cc', 'aa:bb:cc'],
    ])('sends the MAC filter %s lower-cased', async (given, sent) => {
      vi.mocked(mockClient.get).mockResolvedValue({ success: true, data: { devices: [] } });

      await service.listDevices({ filter: { macAddress: given } });

      const url = vi.mocked(mockClient.get).mock.calls[0]?.[0] ?? '';
      const params = new URLSearchParams(url.split('?')[1] ?? '');
      expect(params.get('mac_address')).toBe(sent);
    });
  });

  describe('updateState', () => {
    const request: UpdatePXEStateRequest = {
      deviceId: 'node-3',
      state: 'INSTALLING',
      reason: 'operator retry',
    };

    it('sends a full proto enum name unchanged (a plain JS caller may already pass one)', async () => {
      vi.mocked(mockClient.put).mockResolvedValue({ success: true, data: { device: { id: 'node-3' } } });

      await service.updateState({
        ...request,
        state: 'PROVISIONING_STATE_FAILED' as unknown as UpdatePXEStateRequest['state'],
      });

      expect(mockClient.put).toHaveBeenCalledWith('/v1/pxe/devices/node-3/state', {
        state: 'PROVISIONING_STATE_FAILED',
        reason: 'operator retry',
      });
    });

    it('PUTs the short state as the proto enum name — the server registers PUT, and a POST would 404', async () => {
      vi.mocked(mockClient.put).mockResolvedValue({ success: true, data: { device: { id: 'node-3' } } });

      const result = await service.updateState(request);

      expect(result.success).toBe(true);
      expect(mockClient.put).toHaveBeenCalledTimes(1);
      expect(mockClient.put).toHaveBeenCalledWith('/v1/pxe/devices/node-3/state', {
        state: 'PROVISIONING_STATE_INSTALLING',
        reason: 'operator retry',
      });
      expect(mockClient.post).not.toHaveBeenCalled();
    });

    it('propagates a transport error unchanged', async () => {
      const failure = new Error('409 Conflict: pxe: illegal state transition');
      vi.mocked(mockClient.put).mockRejectedValue(failure);

      await expect(service.updateState(request)).rejects.toBe(failure);
      expect(mockClient.post).not.toHaveBeenCalled();
    });
  });
});
