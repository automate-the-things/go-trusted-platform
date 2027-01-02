/**
 * Unit tests for the paged log reads. They run over the real API client with a
 * fake fetch, so that the path, the query, the unwrapped page and the refusal
 * are those a caller sees.
 */

import { describe, it, expect, vi } from 'vitest';
import { ApiClient } from '../../client/api-client.js';
import { ComputeService, oldestLogPosition } from '../compute-service.js';

const GONE = 'log position is gone: the oldest position left is ';

/** The body of the refusal of a log position that is gone. */
function goneBody(oldest: string): unknown {
  return {
    code: 400,
    error: `${GONE}${oldest}`,
    success: false,
    reason: 'LOG_POSITION_GONE',
    details: { context: { oldest_position: oldest } },
  };
}

/** A compute service whose server gives one answer to every request. */
function serve(status: number, body: unknown): { service: ComputeService; requested: () => URL } {
  const fetch = vi.fn(
    (_url: string, _init?: RequestInit): Promise<Response> =>
      Promise.resolve(
        new Response(JSON.stringify(body), {
          status,
          headers: { 'content-type': 'application/json' },
        })
      )
  );
  const client = new ApiClient({
    baseUrl: 'https://api.example.com',
    fetch: fetch as unknown as typeof globalThis.fetch,
  });
  return {
    service: new ComputeService(client),
    requested: () => new URL(String(fetch.mock.calls[0]?.[0])),
  };
}

function page(messages: string[], nextCursor: string, end: boolean): unknown {
  return {
    success: true,
    payload: {
      entries: messages.map((message) => ({
        timestamp: null,
        level: 'INFO',
        message,
        source: 'serial',
        metadata: {},
      })),
      nextCursor,
      end,
    },
  };
}

describe('readVMLogs', () => {
  it('asks for the first page with no query', async () => {
    const { service, requested } = serve(200, page([], 'c0', true));

    await service.readVMLogs({ id: 'vm/1' });

    expect(requested().pathname).toMatch(/\/v1\/compute\/vms\/vm%2F1\/logs$/);
    expect(requested().search).toBe('');
  });

  it('sends the range, the page size and the cursor', async () => {
    const { service, requested } = serve(200, page([], 'c0', true));

    await service.readVMLogs({
      id: 'vm-1',
      since: '2026-08-01T00:00:00Z',
      until: '2026-08-02T00:00:00+02:00',
      lines: 7,
      cursor: 'a+b/c=',
    });

    expect(Object.fromEntries(requested().searchParams)).toEqual({
      since: '2026-08-01T00:00:00Z',
      until: '2026-08-02T00:00:00+02:00',
      lines: '7',
      cursor: 'a+b/c=',
    });
  });

  it('gives a page with the cursor of the next one', async () => {
    const { service } = serve(200, page(['one', 'two'], 'c2', false));

    const result = await service.readVMLogs({ id: 'vm-1', lines: 2 });

    expect(result.data?.entries.map((entry) => entry.message)).toEqual(['one', 'two']);
    expect(result.data?.nextCursor).toBe('c2');
    expect(result.data?.end).toBe(false);
  });

  it('gives the end with a cursor for a later read', async () => {
    const { service } = serve(200, page([], 'c2', true));

    const result = await service.readVMLogs({ id: 'vm-1', cursor: 'c2' });

    expect(result.data).toEqual({ entries: [], nextCursor: 'c2', end: true });
  });

  it('gives the oldest position left when the position is gone', async () => {
    const { service } = serve(400, goneBody('c9'));

    const result = await service.readVMLogs({ id: 'vm-1', cursor: 'c2' });

    expect(result.success).toBe(false);
    expect(oldestLogPosition(result.error)).toBe('c9');
  });

  it('gives no position for a refused call', async () => {
    const { service } = serve(403, { success: false, error: 'permission denied' });

    const result = await service.readVMLogs({ id: 'vm-1' });

    expect(result.success).toBe(false);
    expect(result.error?.message).toContain('permission denied');
    expect(oldestLogPosition(result.error)).toBeUndefined();
  });
});

describe('readContainerLogs', () => {
  it('sends the outputs beside the page arguments', async () => {
    const { service, requested } = serve(200, page(['one'], 'c1', true));

    const result = await service.readContainerLogs({
      id: 'c-1',
      stderr: true,
      lines: 1,
      cursor: 'c0',
    });

    expect(requested().pathname).toMatch(/\/v1\/compute\/containers\/c-1\/logs$/);
    expect(Object.fromEntries(requested().searchParams)).toEqual({
      stderr: 'true',
      lines: '1',
      cursor: 'c0',
    });
    expect(result.data?.entries[0]?.message).toBe('one');
  });

  it('gives the oldest position left when the position is gone', async () => {
    const { service } = serve(400, goneBody('c9'));

    const result = await service.readContainerLogs({ id: 'c-1', cursor: 'c2' });

    expect(oldestLogPosition(result.error)).toBe('c9');
  });
});

describe('oldestLogPosition', () => {
  it('gives nothing for an invalid since that repeats the sentence', async () => {
    const error = `invalid since: "${GONE}c9"`;
    const { service } = serve(400, { code: 400, error, success: false });

    const result = await service.readVMLogs({ id: 'vm-1', since: `${GONE}c9` });

    expect(result.error?.message).toContain(GONE);
    expect(oldestLogPosition(result.error)).toBeUndefined();
  });

  it('gives nothing without an error or without a position', () => {
    expect(oldestLogPosition(undefined)).toBeUndefined();
    expect(oldestLogPosition({ message: GONE })).toBeUndefined();
  });
});
