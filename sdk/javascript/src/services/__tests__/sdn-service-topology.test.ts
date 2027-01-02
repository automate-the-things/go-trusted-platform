/**
 * Unit tests for SDNService.getNetworkTopology.
 *
 * The route is GET /api/v1/sdn/topology (pkg/webservice/v1/rest/sdn). It binds
 * the query to GetNetworkTopologyRequest under the proto field names and
 * answers with GetNetworkTopologyResponse in protojson form.
 */

import { describe, it, expect, vi, beforeEach } from 'vitest';
import { SDNService } from '../sdn-service.js';
import type { ApiClient } from '../../client/api-client.js';
import type { GetNetworkTopologyResponse } from '../../types/sdn.js';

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

function answer(): GetNetworkTopologyResponse {
  return {
    topology: {
      hosts: [
        {
          id: '1',
          name: 'host-1',
          state: 'TOPOLOGY_HOST_STATE_ANSWERING',
          readAt: '2026-12-30T00:00:00Z',
          bridges: [
            {
              id: 'u-int',
              name: 'br-int',
              portCount: 2,
              flowCount: 3,
              ports: [
                {
                  id: 'p-vm',
                  name: 'tap-1',
                  type: 'system',
                  status: 'PORT_STATUS_UP',
                  vlan: 12,
                  instanceId: 'vm-1',
                  instanceKind: 'vm',
                  tenantId: 'tenant-a',
                },
                {
                  id: 'p-vx',
                  name: 'vxlan0',
                  type: 'vxlan',
                  status: 'PORT_STATUS_UP',
                  vlan: 0,
                  instanceId: '',
                  instanceKind: '',
                  tenantId: '',
                },
              ],
            },
          ],
        },
        {
          id: '2',
          name: '',
          state: 'TOPOLOGY_HOST_STATE_NOT_ANSWERING',
          readAt: null,
          bridges: [],
        },
      ],
      links: [
        {
          kind: 'TOPOLOGY_LINK_KIND_OVERLAY',
          segment: 100012,
          state: 'TOPOLOGY_LINK_STATE_OPEN',
          a: { hostId: '1', bridge: 'br-int', port: 'vxlan0', address: '192.0.2.1' },
          b: { hostId: '', bridge: '', port: '', address: '192.0.2.2' },
        },
      ],
      pagination: { page: 1, pageSize: 2, totalPages: 1, totalItems: '2' },
    },
  };
}

describe('SDNService network topology', () => {
  let service: SDNService;
  let mockClient: ApiClient;

  beforeEach(() => {
    mockClient = createMockApiClient();
    service = new SDNService(mockClient);
  });

  it('reads GET /v1/sdn/topology without a query by default', async () => {
    vi.mocked(mockClient.get).mockResolvedValue({ success: true, data: answer() });

    await service.getNetworkTopology();

    expect(mockClient.get).toHaveBeenCalledTimes(1);
    expect(mockClient.get).toHaveBeenCalledWith('/v1/sdn/topology');
  });

  it('sends the page and the order under the names the route binds', async () => {
    vi.mocked(mockClient.get).mockResolvedValue({ success: true, data: answer() });

    await service.getNetworkTopology({ page: 2, pageSize: 25, sortBy: 'name', ascending: false });

    const url = vi.mocked(mockClient.get).mock.calls[0]?.[0] ?? '';
    const [path = '', query = ''] = url.split('?');
    expect(path).toBe('/v1/sdn/topology');
    expect(Object.fromEntries(new URLSearchParams(query))).toEqual({
      'pagination.page': '2',
      'pagination.pageSize': '25',
      'pagination.sortBy': 'name',
      'pagination.ascending': 'false',
    });
  });

  it('gives the hosts with their bridges, ports and counts', async () => {
    vi.mocked(mockClient.get).mockResolvedValue({ success: true, data: answer() });

    const result = await service.getNetworkTopology();

    expect(result.data).toEqual(answer());
    const bridge = result.data?.topology.hosts[0]?.bridges[0];
    expect(bridge?.portCount).toBe(2);
    expect(bridge?.flowCount).toBe(3);
    expect(bridge?.ports[0]?.instanceId).toBe('vm-1');
  });

  it('keeps a host that does not answer', async () => {
    vi.mocked(mockClient.get).mockResolvedValue({ success: true, data: answer() });

    const result = await service.getNetworkTopology();

    const silent = result.data?.topology.hosts[1];
    expect(silent?.id).toBe('2');
    expect(silent?.state).toBe('TOPOLOGY_HOST_STATE_NOT_ANSWERING');
    expect(silent?.readAt).toBeNull();
  });

  it('gives an open link with what its known end says of the other', async () => {
    vi.mocked(mockClient.get).mockResolvedValue({ success: true, data: answer() });

    const result = await service.getNetworkTopology();

    const link = result.data?.topology.links[0];
    expect(link?.state).toBe('TOPOLOGY_LINK_STATE_OPEN');
    expect(link?.a.port).toBe('vxlan0');
    expect(link?.b).toEqual({ hostId: '', bridge: '', port: '', address: '192.0.2.2' });
  });

  it('gives a refused call as the refusal, without data', async () => {
    const refused = {
      success: false,
      error: { code: 'FORBIDDEN', message: 'sdn:read is required' },
    };
    vi.mocked(mockClient.get).mockResolvedValue(refused);

    const result = await service.getNetworkTopology();

    expect(result).toEqual(refused);
    expect(result.data).toBeUndefined();
  });
});
