/**
 * Unit tests for the IDevID certificate chain.
 */

import { describe, it, expect, vi } from 'vitest';
import { IDevIDService } from '../idevid-service.js';
import type { ApiClient } from '../../client/api-client.js';
import type { GetIDevIDChainResponse } from '../../types/idevid.js';

describe('IDevIDService.getIDevIDChain', () => {
  it('reads the chain and returns the verdict of the server', async () => {
    const chain: GetIDevIDChainResponse = {
      certificates: [],
      verdict: {
        status: 'IDEVID_CHAIN_STATUS_INCOMPLETE',
        position: 2,
        certificate: 'CN=Device CA',
        reason: 'missing',
      },
    };
    const get = vi.fn().mockResolvedValue({ success: true, data: chain });
    const service = new IDevIDService({ get } as unknown as ApiClient);

    const response = await service.getIDevIDChain();

    expect(get).toHaveBeenCalledWith('/v1/idevid/chain');
    expect(response.data).toEqual(chain);
  });
});
