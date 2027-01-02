/**
 * Unit tests for GatewayService (#1774).
 *
 * Every public method is driven against a mocked transport; each test
 * asserts the HTTP verb, the exact path (no Gateway method takes list
 * options, so no query string may appear) and the body, and a table at the
 * end checks that a transport rejection reaches the caller for every method.
 */

import { describe, it, expect, expectTypeOf, vi, beforeEach } from 'vitest';
import { GatewayService } from '../gateway-service.js';
import type {
  GatewayAdmittedVTEP,
  GatewaySnapshot,
  GatewaySnapshotOverlay,
  IPAMPoolCreateRequest,
  IPAMPoolUpdateRequest,
  PerfFlowsRequest,
} from '../../types/gateway.js';
import { ApiClient } from '../../client/api-client.js';

function createMockApiClient(): ApiClient {
  return {
    get: vi.fn().mockResolvedValue({ success: true, data: {} }),
    post: vi.fn().mockResolvedValue({ success: true, data: {} }),
    put: vi.fn().mockResolvedValue({ success: true, data: {} }),
    patch: vi.fn().mockResolvedValue({ success: true, data: {} }),
    delete: vi.fn().mockResolvedValue({ success: true, data: {} }),
    head: vi.fn(),
    options: vi.fn(),
    fetch: vi.fn(),
    baseUrl: 'http://localhost',
  } as unknown as ApiClient;
}

describe('GatewayService', () => {
  let service: GatewayService;
  let mockClient: ApiClient;

  beforeEach(() => {
    mockClient = createMockApiClient();
    service = new GatewayService(mockClient);
  });

  function expectOnly(verb: 'get' | 'post' | 'put' | 'delete'): void {
    for (const other of ['get', 'post', 'put', 'patch', 'delete'] as const) {
      if (other !== verb) {
        expect(mockClient[other]).not.toHaveBeenCalled();
      }
    }
    expect(mockClient[verb]).toHaveBeenCalledTimes(1);
  }

  describe('status', () => {
    it('getStatus GETs /v1/gateway/status and returns the response', async () => {
      const response = { success: true, data: { modes: 3 } };
      vi.mocked(mockClient.get).mockResolvedValue(response);

      const result = await service.getStatus();

      expectOnly('get');
      expect(mockClient.get).toHaveBeenCalledWith('/v1/gateway/status');
      expect(result).toBe(response);
    });

    it('setMode POSTs the request as the body to /v1/gateway/mode', async () => {
      const response = { success: true, data: { modes: 5 } };
      vi.mocked(mockClient.post).mockResolvedValue(response);

      const result = await service.setMode({ modes: 5 });

      expectOnly('post');
      expect(mockClient.post).toHaveBeenCalledWith('/v1/gateway/mode', { modes: 5 });
      expect(result).toBe(response);
    });
  });

  describe('telemetry state', () => {
    it('listState GETs /v1/gateway/state', async () => {
      await service.listState();

      expectOnly('get');
      expect(mockClient.get).toHaveBeenCalledWith('/v1/gateway/state');
    });

    it('getState GETs /v1/gateway/state/{id} with the id encoded', async () => {
      await service.getState('gw/1 a?b');

      expectOnly('get');
      expect(mockClient.get).toHaveBeenCalledWith('/v1/gateway/state/gw%2F1%20a%3Fb');
    });

    it('deleteState DELETEs /v1/gateway/state/{id} with no body', async () => {
      await service.deleteState('example-gateway');

      expectOnly('delete');
      expect(mockClient.delete).toHaveBeenCalledWith('/v1/gateway/state/example-gateway');
    });

    it('deleteState encodes the id', async () => {
      await service.deleteState('a/b');

      expect(mockClient.delete).toHaveBeenCalledWith('/v1/gateway/state/a%2Fb');
    });

    it('getState returns a snapshot with its overlay section', async () => {
      const overlay: GatewaySnapshotOverlay = {
        running: true,
        local_vtep: '198.18.0.1',
        vni_count: 2,
        refused_bindings: 1,
        started_at: '2026-12-02T09:00:00Z',
        uptime: 1_800_000_000_000,
        admitted_vteps: [
          { vtep: '198.18.0.9', device_id: 42, profile_id: 7, verdict_at: '2026-12-02T09:30:00Z' },
        ],
        nd_counters: { punted: 5, answered: 4, meter_dropped: 0, queue_dropped: 0, fell_through: 1 },
      };
      const snapshot: GatewaySnapshot = {
        gateway_id: 'gw-a',
        reported_at: '2026-12-02T09:30:00Z',
        overlay,
      };
      const response = { success: true, data: snapshot };
      vi.mocked(mockClient.get).mockResolvedValue(response);

      const result = await service.getState('gw-a');

      expect(result).toBe(response);
      expect(result.data?.overlay).toStrictEqual(overlay);
      expectTypeOf(result.data?.overlay).toEqualTypeOf<GatewaySnapshotOverlay | undefined>();
    });
  });

  // The admitted-VTEP reads are rest/gateway/vteps.go, mounted at
  // /api/v1/sdn/gateway/overlay; they answer in protobuf JSON.
  // TestSDKJSAdmittedVTEPPaths sends the same paths through the Go router.
  describe('admitted VTEPs', () => {
    // Both ids are above 2^53, so a JSON number would lose digits.
    const wireVTEP = {
      vtep: '2001:db8::9',
      deviceId: '9007199254740993',
      hostId: 'host-a',
      serial: 'SER-1',
      hostname: 'node-a',
      allocationId: 'alloc-1',
      baselineSource: 'golden',
      profileId: '9223372036854775809',
      verdictAt: '2026-12-02T09:30:00Z',
    };
    const withoutValues = {
      vtep: '198.18.0.9',
      deviceId: '0',
      hostId: '',
      serial: '',
      hostname: '',
      allocationId: '',
      baselineSource: '',
      profileId: '0',
    };

    it('listAdmittedVTEPs GETs /v1/sdn/gateway/overlay/vteps for the gateway and maps every VTEP', async () => {
      vi.mocked(mockClient.get).mockResolvedValue({
        success: true,
        data: { vteps: [wireVTEP, { ...withoutValues, verdictAt: null }] },
      });

      const result = await service.listAdmittedVTEPs('gw-a');

      expectOnly('get');
      expect(mockClient.get).toHaveBeenCalledWith('/v1/sdn/gateway/overlay/vteps?gateway_id=gw-a');
      expect(result).toStrictEqual({ success: true, data: [wireVTEP, withoutValues] });
      expectTypeOf(result.data).toEqualTypeOf<GatewayAdmittedVTEP[] | undefined>();
    });

    it('listAdmittedVTEPs encodes the gateway id in the query', async () => {
      await service.listAdmittedVTEPs('gw/1 a&b');

      expect(mockClient.get).toHaveBeenCalledWith('/v1/sdn/gateway/overlay/vteps?gateway_id=gw%2F1%20a%26b');
    });

    it.each([{ vteps: [] }, {}])('listAdmittedVTEPs maps %j to an empty list', async (data) => {
      vi.mocked(mockClient.get).mockResolvedValue({ success: true, data });

      await expect(service.listAdmittedVTEPs('gw-a')).resolves.toStrictEqual({ success: true, data: [] });
    });

    it('getAdmittedVTEP GETs the VTEP with an IPv6 address encoded and maps the answer', async () => {
      vi.mocked(mockClient.get).mockResolvedValue({ success: true, data: { vtep: wireVTEP } });

      const result = await service.getAdmittedVTEP('2001:db8::9', 'gw-a');

      expectOnly('get');
      expect(mockClient.get).toHaveBeenCalledWith(
        '/v1/sdn/gateway/overlay/vteps/2001%3Adb8%3A%3A9?gateway_id=gw-a'
      );
      expect(result).toStrictEqual({ success: true, data: wireVTEP });
      expectTypeOf(result.data).toEqualTypeOf<GatewayAdmittedVTEP | undefined>();
    });

    it.each([{ vtep: '198.18.0.9' }, { ...withoutValues, verdictAt: null }])(
      'getAdmittedVTEP leaves the verdict time out of %j',
      async (vtep) => {
        vi.mocked(mockClient.get).mockResolvedValue({ success: true, data: { vtep } });

        const result = await service.getAdmittedVTEP('198.18.0.9', 'gw-a');

        expect(result).toStrictEqual({ success: true, data: withoutValues });
      }
    );

    it('both reads return a 503 as it is', async () => {
      const response = {
        success: false,
        code: 503,
        error: { code: 'SERVICE_NOT_CONFIGURED', message: 'gateway overlay not configured' },
      };
      vi.mocked(mockClient.get).mockResolvedValue(response);

      await expect(service.listAdmittedVTEPs('gw-a')).resolves.toBe(response);
      await expect(service.getAdmittedVTEP('198.18.0.9', 'gw-a')).resolves.toBe(response);
    });
  });

  describe('NAT64', () => {
    it('getNAT64Status GETs the absolute daemon path, not one under basePath', async () => {
      await service.getNAT64Status();

      expectOnly('get');
      expect(mockClient.get).toHaveBeenCalledWith('/v1/sdn/gateway/nat64/status');
    });
  });

  describe('BGP', () => {
    it('getBGPStatus GETs /v1/gateway/bgp/status', async () => {
      await service.getBGPStatus();

      expectOnly('get');
      expect(mockClient.get).toHaveBeenCalledWith('/v1/gateway/bgp/status');
    });

    it('listBGPPeers GETs /v1/gateway/bgp/peers', async () => {
      await service.listBGPPeers();

      expectOnly('get');
      expect(mockClient.get).toHaveBeenCalledWith('/v1/gateway/bgp/peers');
    });

    it('announcePrefix POSTs the request as the body to /v1/gateway/bgp/prefixes', async () => {
      const request = { prefix: '2001:db8::/48', nextHop: '2001:db8::1' };

      await service.announcePrefix(request);

      expectOnly('post');
      expect(mockClient.post).toHaveBeenCalledWith('/v1/gateway/bgp/prefixes', request);
    });

    // The router registers DELETE /gateway/bgp/prefixes and reads the CIDR
    // from the `prefix` query parameter (router.go withdrawPrefix).
    it('withdrawPrefix DELETEs /bgp/prefixes with the CIDR in the prefix query, encoded', async () => {
      await service.withdrawPrefix({ prefix: '198.51.100.0/24' });

      expectOnly('delete');
      expect(mockClient.delete).toHaveBeenCalledWith('/v1/gateway/bgp/prefixes?prefix=198.51.100.0%2F24');
    });

    it('withdrawPrefix encodes an IPv6 CIDR in the query', async () => {
      await service.withdrawPrefix({ prefix: '2001:db8::/48' });

      expect(mockClient.delete).toHaveBeenCalledWith(
        '/v1/gateway/bgp/prefixes?prefix=2001%3Adb8%3A%3A%2F48'
      );
    });

    it('listAnnouncedPrefixes GETs /v1/gateway/bgp/prefixes', async () => {
      await service.listAnnouncedPrefixes();

      expectOnly('get');
      expect(mockClient.get).toHaveBeenCalledWith('/v1/gateway/bgp/prefixes');
    });
  });

  describe('IPAM', () => {
    it('listIPAMPools GETs /v1/gateway/ipam/pools', async () => {
      await service.listIPAMPools();

      expectOnly('get');
      expect(mockClient.get).toHaveBeenCalledWith('/v1/gateway/ipam/pools');
    });

    // The router registers POST /gateway/ipam/allocations and decodes an
    // AllocateIPRequest (pool_id, device_id, hostname) from the body.
    it('allocateIP POSTs /ipam/allocations with poolId, deviceId and hostname in the body', async () => {
      const request = { poolId: 'pool a', deviceId: 'dev-1', hostname: 'node-1' };
      await service.allocateIP(request);

      expectOnly('post');
      expect(mockClient.post).toHaveBeenCalledWith('/v1/gateway/ipam/allocations', {
        poolId: 'pool a',
        deviceId: 'dev-1',
        hostname: 'node-1',
      });
    });

    it('allocateIP sends the poolId alone when the optional fields are not given', async () => {
      await service.allocateIP({ poolId: 'p1' });

      expect(mockClient.post).toHaveBeenCalledWith('/v1/gateway/ipam/allocations', { poolId: 'p1' });
    });

    // The router registers DELETE /gateway/ipam/allocations and reads the
    // address from the `ip` query parameter (router.go releaseIP).
    it('releaseIP DELETEs /ipam/allocations with the address in the ip query, encoded', async () => {
      await service.releaseIP({ ip: 'fd00::1' });

      expectOnly('delete');
      expect(mockClient.delete).toHaveBeenCalledWith('/v1/gateway/ipam/allocations?ip=fd00%3A%3A1');
    });

    it('listAllocations with no request GETs every allocation', async () => {
      await service.listAllocations();

      expectOnly('get');
      expect(mockClient.get).toHaveBeenCalledWith('/v1/gateway/ipam/allocations');
    });

    // The router registers only GET /gateway/ipam/allocations; the pool
    // filter goes in the poolId query parameter, never a /pools/{id} path.
    it('listAllocations with a pool id GETs /ipam/allocations with the poolId query, encoded', async () => {
      await service.listAllocations({ poolId: 'pool/1' });

      expectOnly('get');
      expect(mockClient.get).toHaveBeenCalledWith('/v1/gateway/ipam/allocations?poolId=pool%2F1');
    });

    it('listAllocations with an empty pool id GETs every allocation', async () => {
      await service.listAllocations({ poolId: '' });

      expectOnly('get');
      expect(mockClient.get).toHaveBeenCalledWith('/v1/gateway/ipam/allocations');
    });
  });

  // The pool CRUD surface is rest/gateway/ipam.go, mounted at
  // /api/v1/sdn/gateway/ipam; its wire is snake_case.
  describe('IPAM pool CRUD', () => {
    const wirePool = {
      id: 'pool-1',
      name: 'tenant-a',
      cidr: '198.51.100.0/24',
      gateway: '198.51.100.1',
      zone: 'zone-a',
      description: 'tenant a pool',
      total: 254,
      allocated: 4,
      available: 250,
      default_lease_duration_nanos: 3600000000000,
      inactivity_timeout_nanos: 600000000000,
      reserved: ['198.51.100.0/28'],
      range_start: '198.51.100.20',
      range_end: '198.51.100.200',
      created_at: '2026-12-01T10:00:00Z',
      updated_at: '2026-12-02T10:00:00Z',
    };
    const mappedPool = {
      id: 'pool-1',
      name: 'tenant-a',
      cidr: '198.51.100.0/24',
      gateway: '198.51.100.1',
      zone: 'zone-a',
      description: 'tenant a pool',
      total: 254,
      allocated: 4,
      available: 250,
      defaultLeaseDurationNanos: 3600000000000,
      inactivityTimeoutNanos: 600000000000,
      reserved: ['198.51.100.0/28'],
      rangeStart: '198.51.100.20',
      rangeEnd: '198.51.100.200',
      createdAt: '2026-12-01T10:00:00Z',
      updatedAt: '2026-12-02T10:00:00Z',
    };

    it('createIPAMPool POSTs the snake_case pool to /v1/sdn/gateway/ipam/pools and maps the answer', async () => {
      vi.mocked(mockClient.post).mockResolvedValue({ success: true, data: wirePool });

      const result = await service.createIPAMPool({
        id: 'pool-1',
        name: 'tenant-a',
        cidr: '198.51.100.0/24',
        gateway: '198.51.100.1',
        zone: 'zone-a',
        description: 'tenant a pool',
        defaultLeaseDurationNanos: 3600000000000,
        inactivityTimeoutNanos: 600000000000,
        reserved: ['198.51.100.0/28'],
        rangeStart: '198.51.100.20',
        rangeEnd: '198.51.100.200',
      });

      expectOnly('post');
      expect(mockClient.post).toHaveBeenCalledWith('/v1/sdn/gateway/ipam/pools', {
        id: 'pool-1',
        name: 'tenant-a',
        cidr: '198.51.100.0/24',
        gateway: '198.51.100.1',
        zone: 'zone-a',
        description: 'tenant a pool',
        default_lease_duration_nanos: 3600000000000,
        inactivity_timeout_nanos: 600000000000,
        reserved: ['198.51.100.0/28'],
        range_start: '198.51.100.20',
        range_end: '198.51.100.200',
      });
      expect(result).toEqual({ success: true, data: mappedPool });
    });

    it('getIPAMPool GETs /v1/sdn/gateway/ipam/pools/{id}, encoded, and maps the answer', async () => {
      vi.mocked(mockClient.get).mockResolvedValue({ success: true, data: wirePool });

      const result = await service.getIPAMPool('pool/1');

      expectOnly('get');
      expect(mockClient.get).toHaveBeenCalledWith('/v1/sdn/gateway/ipam/pools/pool%2F1');
      expect(result).toEqual({ success: true, data: mappedPool });
    });

    it('getIPAMPool maps a pool with only the required fields to a record without the others', async () => {
      vi.mocked(mockClient.get).mockResolvedValue({
        success: true,
        data: { id: 'p2', name: 'bare', cidr: '203.0.113.0/24', total: 254, allocated: 0, available: 254 },
      });

      const result = await service.getIPAMPool('p2');

      expect(result.data).toEqual({
        id: 'p2',
        name: 'bare',
        cidr: '203.0.113.0/24',
        total: 254,
        allocated: 0,
        available: 254,
      });
    });

    it('updateIPAMPool PUTs only the fields the caller set', async () => {
      vi.mocked(mockClient.put).mockResolvedValue({ success: true, data: wirePool });

      const result = await service.updateIPAMPool('pool-1', { description: 'renamed' });

      expectOnly('put');
      expect(mockClient.put).toHaveBeenCalledWith('/v1/sdn/gateway/ipam/pools/pool-1', {
        description: 'renamed',
      });
      expect(result).toEqual({ success: true, data: mappedPool });
    });

    it('updateIPAMPool sends an empty reserved list and empty range bounds, which clear them', async () => {
      await service.updateIPAMPool('pool-1', { reserved: [], rangeStart: '', rangeEnd: '' });

      expect(mockClient.put).toHaveBeenCalledWith('/v1/sdn/gateway/ipam/pools/pool-1', {
        reserved: [],
        range_start: '',
        range_end: '',
      });
    });

    it('updateIPAMPool with no fields sends an empty body', async () => {
      await service.updateIPAMPool('pool-1', {});

      expect(mockClient.put).toHaveBeenCalledWith('/v1/sdn/gateway/ipam/pools/pool-1', {});
    });

    it('createIPAMPool needs a name and a CIDR, by type', () => {
      expectTypeOf<{ name: string; cidr: string }>().toExtend<IPAMPoolCreateRequest>();
      expectTypeOf<{ name: string }>().not.toExtend<IPAMPoolCreateRequest>();
      expectTypeOf<{ cidr: string }>().not.toExtend<IPAMPoolCreateRequest>();
    });

    it('updateIPAMPool refuses the fields fixed at creation, by type, and never sends them', async () => {
      expectTypeOf<{ name: string }>().toExtend<IPAMPoolUpdateRequest>();
      expectTypeOf<{ id: string }>().not.toExtend<IPAMPoolUpdateRequest>();
      expectTypeOf<{ cidr: string }>().not.toExtend<IPAMPoolUpdateRequest>();

      const untyped = { name: 'renamed', id: 'other', cidr: '203.0.113.0/24' } as unknown;
      await service.updateIPAMPool('pool-1', untyped as IPAMPoolUpdateRequest);

      expect(mockClient.put).toHaveBeenCalledWith('/v1/sdn/gateway/ipam/pools/pool-1', { name: 'renamed' });
    });

    it('deleteIPAMPool DELETEs /v1/sdn/gateway/ipam/pools/{id} and maps the action answer', async () => {
      vi.mocked(mockClient.delete).mockResolvedValue({
        success: true,
        data: {
          resource_id: 'pool-1',
          resource_type: 'ipam_pool',
          action: 'delete',
          success: true,
          message: 'pool deleted',
        },
      });

      const result = await service.deleteIPAMPool('pool 1');

      expectOnly('delete');
      expect(mockClient.delete).toHaveBeenCalledWith('/v1/sdn/gateway/ipam/pools/pool%201');
      expect(result).toEqual({
        success: true,
        data: {
          resourceId: 'pool-1',
          resourceType: 'ipam_pool',
          action: 'delete',
          success: true,
          message: 'pool deleted',
        },
      });
    });
  });

  // The load balancer surface is rest/gateway/lb.go, mounted at
  // /api/v1/sdn/gateway/lb; its wire is snake_case.
  describe('load balancer', () => {
    const wireVIP = {
      address: '198.51.100.5',
      port: 443,
      protocol: 'tcp',
      algorithm: 'round_robin',
      ct_zone: 7,
      group_id: 42,
      backends: [
        { backend: { address: '192.0.2.10', port: 8080, weight: 3 }, healthy: true },
        { backend: { address: '192.0.2.11', port: 8081 }, healthy: false },
      ],
    };
    const mappedVIP = {
      address: '198.51.100.5',
      port: 443,
      protocol: 'tcp',
      algorithm: 'round_robin',
      ctZone: 7,
      groupId: 42,
      backends: [
        { backend: { address: '192.0.2.10', port: 8080, weight: 3 }, healthy: true },
        { backend: { address: '192.0.2.11', port: 8081 }, healthy: false },
      ],
    };

    it('addVIP POSTs the VIP to /v1/sdn/gateway/lb/vips and maps the answer', async () => {
      vi.mocked(mockClient.post).mockResolvedValue({ success: true, data: wireVIP });

      const result = await service.addVIP({
        address: '198.51.100.5',
        port: 443,
        protocol: 'tcp',
        algorithm: 'round_robin',
        backends: [
          { address: '192.0.2.10', port: 8080, weight: 3 },
          { address: '192.0.2.11', port: 8081 },
        ],
      });

      expectOnly('post');
      expect(mockClient.post).toHaveBeenCalledWith('/v1/sdn/gateway/lb/vips', {
        address: '198.51.100.5',
        port: 443,
        protocol: 'tcp',
        algorithm: 'round_robin',
        backends: [
          { address: '192.0.2.10', port: 8080, weight: 3 },
          { address: '192.0.2.11', port: 8081 },
        ],
      });
      expect(result).toStrictEqual({ success: true, data: mappedVIP });
    });

    it('addVIP leaves an unset algorithm out of the body', async () => {
      vi.mocked(mockClient.post).mockResolvedValue({ success: true, data: wireVIP });

      await service.addVIP({ address: '198.51.100.5', port: 443, protocol: 'tcp', backends: [] });

      expect(vi.mocked(mockClient.post).mock.calls[0]?.[1]).toStrictEqual({
        address: '198.51.100.5',
        port: 443,
        protocol: 'tcp',
        backends: [],
      });
    });

    it('listVIPs GETs /v1/sdn/gateway/lb/vips and maps every VIP', async () => {
      vi.mocked(mockClient.get).mockResolvedValue({
        success: true,
        data: { vips: [wireVIP], count: 1, timestamp: '2026-12-01T10:00:00Z' },
      });

      const result = await service.listVIPs();

      expectOnly('get');
      expect(mockClient.get).toHaveBeenCalledWith('/v1/sdn/gateway/lb/vips');
      expect(result).toStrictEqual({
        success: true,
        data: { vips: [mappedVIP], count: 1, timestamp: '2026-12-01T10:00:00Z' },
      });
    });

    it('getVIP GETs /v1/sdn/gateway/lb/vips/{protocol}/{address}/{port} and maps the answer', async () => {
      vi.mocked(mockClient.get).mockResolvedValue({ success: true, data: wireVIP });

      const result = await service.getVIP('tcp', '198.51.100.5', 443);

      expectOnly('get');
      expect(mockClient.get).toHaveBeenCalledWith('/v1/sdn/gateway/lb/vips/tcp/198.51.100.5/443');
      expect(result).toStrictEqual({ success: true, data: mappedVIP });
    });

    it('getVIP escapes an IPv6 address in the path', async () => {
      vi.mocked(mockClient.get).mockResolvedValue({ success: true, data: wireVIP });

      await service.getVIP('udp', '2001:db8::5', 443);

      expect(mockClient.get).toHaveBeenCalledWith(
        '/v1/sdn/gateway/lb/vips/udp/2001%3Adb8%3A%3A5/443'
      );
    });

    it('removeVIP DELETEs the VIP path, escaped, and maps the action answer', async () => {
      vi.mocked(mockClient.delete).mockResolvedValue({
        success: true,
        data: {
          resource_id: 'tcp/2001:db8::5:443',
          resource_type: 'vip',
          action: 'remove',
          success: true,
        },
      });

      const result = await service.removeVIP('tcp', '2001:db8::5', 443);

      expectOnly('delete');
      expect(mockClient.delete).toHaveBeenCalledWith(
        '/v1/sdn/gateway/lb/vips/tcp/2001%3Adb8%3A%3A5/443'
      );
      expect(result).toStrictEqual({
        success: true,
        data: {
          resourceId: 'tcp/2001:db8::5:443',
          resourceType: 'vip',
          action: 'remove',
          success: true,
        },
      });
    });

    it('setVIPBackends PUTs {backends} to the escaped VIP path and maps the answer', async () => {
      vi.mocked(mockClient.put).mockResolvedValue({ success: true, data: wireVIP });

      const result = await service.setVIPBackends('tcp', '2001:db8::5', 443, [
        { address: '192.0.2.10', port: 8080, weight: 3 },
        { address: '192.0.2.11', port: 8081 },
      ]);

      expectOnly('put');
      expect(mockClient.put).toHaveBeenCalledWith(
        '/v1/sdn/gateway/lb/vips/tcp/2001%3Adb8%3A%3A5/443/backends',
        {
          backends: [
            { address: '192.0.2.10', port: 8080, weight: 3 },
            { address: '192.0.2.11', port: 8081 },
          ],
        }
      );
      expect(result).toStrictEqual({ success: true, data: mappedVIP });
    });

    it('getLBStatus GETs /v1/sdn/gateway/lb/status and maps the answer', async () => {
      vi.mocked(mockClient.get).mockResolvedValue({
        success: true,
        data: {
          active: true,
          vip_count: 2,
          healthy_backends: 3,
          total_backends: 4,
          last_reconcile: '2026-12-01T10:00:00Z',
          timestamp: '2026-12-01T10:00:05Z',
        },
      });

      const result = await service.getLBStatus();

      expectOnly('get');
      expect(mockClient.get).toHaveBeenCalledWith('/v1/sdn/gateway/lb/status');
      expect(result).toStrictEqual({
        success: true,
        data: {
          active: true,
          vipCount: 2,
          healthyBackends: 3,
          totalBackends: 4,
          lastReconcile: '2026-12-01T10:00:00Z',
          timestamp: '2026-12-01T10:00:05Z',
        },
      });
    });

    it('getLBStatus leaves lastReconcile out before the first reconcile', async () => {
      vi.mocked(mockClient.get).mockResolvedValue({
        success: true,
        data: {
          active: true,
          vip_count: 0,
          healthy_backends: 0,
          total_backends: 0,
          last_reconcile: '0001-01-01T00:00:00Z',
          timestamp: '2026-12-01T10:00:05Z',
        },
      });

      const result = await service.getLBStatus();

      expect(result.data).toStrictEqual({
        active: true,
        vipCount: 0,
        healthyBackends: 0,
        totalBackends: 0,
        timestamp: '2026-12-01T10:00:05Z',
      });
    });
  });

  // The counters are rest/gateway/perf.go, mounted at
  // /api/v1/sdn/gateway/perf; the wire is snake_case.
  describe('datapath counters', () => {
    const wireDatapath = {
      hits: 1000,
      misses: 20,
      lost: 1,
      offloaded_flow_count: 5,
      hw_offload_enabled: true,
      datapath_type: 'netdev',
      bridge: 'br-example',
    };

    it('getPerfDatapath GETs /v1/sdn/gateway/perf/datapath and maps the answer', async () => {
      vi.mocked(mockClient.get).mockResolvedValue({ success: true, data: wireDatapath });

      const result = await service.getPerfDatapath();

      expectOnly('get');
      expect(mockClient.get).toHaveBeenCalledWith('/v1/sdn/gateway/perf/datapath');
      expect(result).toStrictEqual({
        success: true,
        data: {
          hits: 1000,
          misses: 20,
          lost: 1,
          offloadedFlowCount: 5,
          hwOffloadEnabled: true,
          datapathType: 'netdev',
          bridge: 'br-example',
        },
      });
    });

    it('getPerfDatapath sends the bridge query, encoded', async () => {
      vi.mocked(mockClient.get).mockResolvedValue({ success: true, data: wireDatapath });

      await service.getPerfDatapath('br&1');

      expect(mockClient.get).toHaveBeenCalledWith('/v1/sdn/gateway/perf/datapath?bridge=br%261');
    });

    it('getPerfConntrack with no zone GETs /v1/sdn/gateway/perf/conntrack and maps the answer', async () => {
      vi.mocked(mockClient.get).mockResolvedValue({
        success: true,
        data: { total_entries: 12, per_zone: { '0': 5, '7': 7 } },
      });

      const result = await service.getPerfConntrack();

      expectOnly('get');
      expect(mockClient.get).toHaveBeenCalledWith('/v1/sdn/gateway/perf/conntrack');
      expect(result).toStrictEqual({
        success: true,
        data: { totalEntries: 12, perZone: { '0': 5, '7': 7 } },
      });
    });

    it('getPerfConntrack sends zone 0, which is a real zone', async () => {
      vi.mocked(mockClient.get).mockResolvedValue({
        success: true,
        data: { total_entries: 5, per_zone: { '0': 5 } },
      });

      await service.getPerfConntrack(0);

      expect(mockClient.get).toHaveBeenCalledWith('/v1/sdn/gateway/perf/conntrack?zone=0');
    });
  });

  // POST /api/v1/sdn/gateway/perf/flows. TestSDKJSPerfFlowsBody
  // (pkg/webservice/v1/rest/gateway/sdk_js_lb_body_test.go) sends the bodies
  // below through the real router.
  describe('flow measurement', () => {
    const path = '/v1/sdn/gateway/perf/flows';
    const once = { retry: { enabled: false }, timeout: 120_000 };
    const wireFlows = {
      installed: 5000,
      duration_ns: 250_000_000,
      flows_per_second: 20_000,
      batched: true,
      bridge: 'br-example',
    };

    /** A service on the real client, which would retry a network error twice. */
    function serviceOn(fetch: (url: string, init: RequestInit) => Promise<Response>): GatewayService {
      return new GatewayService(
        new ApiClient({
          baseUrl: 'https://platform.test/api',
          fetch: fetch as unknown as typeof globalThis.fetch,
          retry: { maxRetries: 2, initialDelayMs: 1, maxDelayMs: 1 },
        })
      );
    }

    it('getPerfFlows POSTs the request and maps the answer', async () => {
      vi.mocked(mockClient.post).mockResolvedValue({ success: true, data: wireFlows });

      const result = await service.getPerfFlows({ count: 5000, batch: true, bridge: 'br-example' });

      expectOnly('post');
      expect(mockClient.post).toHaveBeenCalledWith(path, { count: 5000, batch: true, bridge: 'br-example' }, once);
      expect(result).toStrictEqual({
        success: true,
        data: {
          installed: 5000,
          durationNs: 250_000_000,
          flowsPerSecond: 20_000,
          batched: true,
          bridge: 'br-example',
        },
      });
    });

    it.each([
      ['nothing', undefined, '{}'],
      ['an empty request', {}, '{}'],
      ['a field set to undefined', { count: undefined, batch: false }, '{"batch":false}'],
      ['a field the server does not know', { count: 10, duration: 5 }, '{"count":10}'],
      [
        'every field',
        { count: 5000, batch: true, bridge: 'br-example' },
        '{"count":5000,"batch":true,"bridge":"br-example"}',
      ],
    ])('getPerfFlows given %s sends only the fields that are set', async (_name, request, body) => {
      const fetch = vi.fn((_url: string, _init: RequestInit) =>
        Promise.resolve(
          new Response(JSON.stringify({ code: 200, success: true, payload: wireFlows }), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          })
        )
      );

      const result = await serviceOn(fetch).getPerfFlows(request as PerfFlowsRequest | undefined);

      expect(result.data?.installed).toBe(5000);
      expect(fetch).toHaveBeenCalledTimes(1);
      expect(fetch.mock.calls[0]?.[0]).toBe(`https://platform.test/api${path}`);
      expect(fetch.mock.calls[0]?.[1].method).toBe('POST');
      expect(fetch.mock.calls[0]?.[1].body).toBe(body);
    });

    it('getPerfFlows returns a 403 as it is', async () => {
      const refusal = {
        success: false,
        error: { code: 'FORBIDDEN', message: 'system tenant required', status: 403 },
      };
      vi.mocked(mockClient.post).mockResolvedValue(refusal);

      await expect(service.getPerfFlows()).resolves.toBe(refusal);
    });

    it('getPerfFlows is sent once when the answer is lost, so one call cannot start two runs', async () => {
      const fetch = vi.fn(() => Promise.reject(new TypeError('fetch failed')));

      const result = await serviceOn(fetch).getPerfFlows();

      expect(result.success).toBe(false);
      expect(fetch).toHaveBeenCalledTimes(1);
    });
  });

  describe('errors', () => {
    const cases: Array<[string, 'get' | 'post' | 'put' | 'delete', (s: GatewayService) => Promise<unknown>]> = [
      ['getStatus', 'get', (s) => s.getStatus()],
      ['setMode', 'post', (s) => s.setMode({ modes: 1 })],
      ['listState', 'get', (s) => s.listState()],
      ['getState', 'get', (s) => s.getState('example-gateway')],
      ['deleteState', 'delete', (s) => s.deleteState('example-gateway')],
      ['listAdmittedVTEPs', 'get', (s) => s.listAdmittedVTEPs('gw-a')],
      ['getAdmittedVTEP', 'get', (s) => s.getAdmittedVTEP('198.18.0.9', 'gw-a')],
      ['getNAT64Status', 'get', (s) => s.getNAT64Status()],
      ['getBGPStatus', 'get', (s) => s.getBGPStatus()],
      ['listBGPPeers', 'get', (s) => s.listBGPPeers()],
      ['announcePrefix', 'post', (s) => s.announcePrefix({ prefix: '198.51.100.0/24' })],
      ['withdrawPrefix', 'delete', (s) => s.withdrawPrefix({ prefix: '198.51.100.0/24' })],
      ['listAnnouncedPrefixes', 'get', (s) => s.listAnnouncedPrefixes()],
      ['listIPAMPools', 'get', (s) => s.listIPAMPools()],
      ['allocateIP', 'post', (s) => s.allocateIP({ poolId: 'p1' })],
      ['releaseIP', 'delete', (s) => s.releaseIP({ ip: '198.51.100.5' })],
      ['listAllocations', 'get', (s) => s.listAllocations({ poolId: 'p1' })],
      ['createIPAMPool', 'post', (s) => s.createIPAMPool({ name: 'p1', cidr: '198.51.100.0/24' })],
      ['getIPAMPool', 'get', (s) => s.getIPAMPool('p1')],
      ['updateIPAMPool', 'put', (s) => s.updateIPAMPool('p1', { name: 'p2' })],
      ['deleteIPAMPool', 'delete', (s) => s.deleteIPAMPool('p1')],
      [
        'addVIP',
        'post',
        (s) => s.addVIP({ address: '198.51.100.5', port: 443, protocol: 'tcp', backends: [] }),
      ],
      ['listVIPs', 'get', (s) => s.listVIPs()],
      ['getVIP', 'get', (s) => s.getVIP('tcp', '198.51.100.5', 443)],
      ['removeVIP', 'delete', (s) => s.removeVIP('tcp', '198.51.100.5', 443)],
      ['setVIPBackends', 'put', (s) => s.setVIPBackends('tcp', '198.51.100.5', 443, [])],
      ['getLBStatus', 'get', (s) => s.getLBStatus()],
      ['getPerfFlows', 'post', (s) => s.getPerfFlows()],
      ['getPerfDatapath', 'get', (s) => s.getPerfDatapath()],
      ['getPerfConntrack', 'get', (s) => s.getPerfConntrack()],
    ];

    it.each(cases)('%s propagates a transport rejection', async (_name, verb, call) => {
      const failure = new Error('transport down');
      vi.mocked(mockClient[verb]).mockRejectedValue(failure);

      await expect(call(service)).rejects.toBe(failure);
    });

    it.each(cases)('%s returns an unsuccessful response unchanged', async (_name, verb, call) => {
      const response = { success: false, error: { code: 'UNAVAILABLE', message: 'gateway not running' } };
      vi.mocked(mockClient[verb]).mockResolvedValue(response);

      await expect(call(service)).resolves.toBe(response);
    });
  });
});
