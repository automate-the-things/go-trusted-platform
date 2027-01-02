/**
 * getClient outside a desktop application: which base URL its REST client gets.
 */

import { describe, it, expect } from 'vitest';
import { getDefaultBaseUrl } from '../config.js';
import { getClient } from '../factory.js';
import { PlatformClient } from '../platform-client.js';

describe('getClient', () => {
  it.each([
    ['no config', undefined],
    ['a config without baseUrl', {}],
  ])('uses the default base URL with %s', async (_name, config) => {
    const client = await getClient(config);

    expect(client).toBeInstanceOf(PlatformClient);
    expect((client as PlatformClient).baseUrl).toBe(getDefaultBaseUrl());
  });

  it('uses the base URL of the config', async () => {
    const client = await getClient({ baseUrl: 'https://platform.example.com' });

    expect((client as PlatformClient).baseUrl).toBe('https://platform.example.com');
  });

  it('refuses an empty base URL', async () => {
    await expect(getClient({ baseUrl: '' })).rejects.toThrow('baseUrl cannot be empty');
  });
});
