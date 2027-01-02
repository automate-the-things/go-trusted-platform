/**
 * The built-in header and Retry-After interceptors over a real ApiClient, with
 * every form of headers an earlier interceptor may leave behind.
 */

import { describe, it, expect, vi } from 'vitest';
import { ApiClient } from '../api-client.js';
import {
  createAuthInterceptor,
  createLoggingRequestInterceptor,
  createRequestIdInterceptor,
  createRetryAfterInterceptor,
  type RequestInterceptor,
} from '../interceptors.js';

/** Sends one GET through the interceptors and returns the headers fetch got. */
async function sentHeaders(...interceptors: RequestInterceptor[]): Promise<Headers> {
  const fetch = vi.fn((_url: string, _init?: RequestInit) =>
    Promise.resolve(new Response('{}', { status: 200, headers: { 'Content-Type': 'application/json' } }))
  );
  const client = new ApiClient({ baseUrl: 'https://api.example.com', fetch: fetch as unknown as typeof globalThis.fetch });
  interceptors.forEach((interceptor) => client.addRequestInterceptor(interceptor));

  await client.get('/v1/ca/info');

  expect(fetch).toHaveBeenCalledTimes(1);
  return new Headers(fetch.mock.calls[0]?.[1]?.headers);
}

/**
 * A Headers object as another realm, such as an iframe, makes it: it has the
 * entries and the iterator of Headers, and is no instance of the local class.
 */
function foreignHeaders(pairs: Array<[string, string]>): Headers {
  const own = new Headers(pairs);
  const foreign = { entries: () => own.entries(), [Symbol.iterator]: () => own[Symbol.iterator]() };
  // Not enumerable, as on a real Headers object, whose methods are on its prototype.
  return Object.create(foreign) as Headers;
}

const forms: Array<[string, (pairs: Array<[string, string]>) => HeadersInit]> = [
  ['an array of pairs', (pairs) => pairs],
  ['a Headers object', (pairs) => new Headers(pairs)],
  ['a Headers object of another realm', foreignHeaders],
  ['a record', (pairs) => Object.fromEntries(pairs)],
];

describe.each(forms)('header interceptors after %s', (_name, form) => {
  const leave = (pairs: Array<[string, string]>): RequestInterceptor => (config) => ({ ...config, headers: form(pairs) });

  it('keeps the headers and adds the token', async () => {
    const headers = await sentHeaders(leave([['X-Tenant', 't1']]), createAuthInterceptor(() => 'abc'));

    expect(Object.fromEntries(headers)).toEqual({ 'x-tenant': 't1', authorization: 'Bearer abc' });
  });

  it.each(['Authorization', 'authorization', 'AUTHORIZATION'])('replaces an earlier %s header', async (key) => {
    const headers = await sentHeaders(leave([[key, 'Bearer old']]), createAuthInterceptor(() => 'abc'));

    expect(headers.get('Authorization')).toBe('Bearer abc');
  });

  it.each(['X-Request-ID', 'x-request-id'])('replaces an earlier %s header', async (key) => {
    const headers = await sentHeaders(leave([[key, 'old']]), createRequestIdInterceptor(() => 'id-1'));

    expect(headers.get('X-Request-ID')).toBe('id-1');
  });

  it('keeps the headers and adds the request ID', async () => {
    const headers = await sentHeaders(leave([['X-Tenant', 't1']]), createRequestIdInterceptor(() => 'id-1'));

    expect(Object.fromEntries(headers)).toEqual({ 'x-tenant': 't1', 'x-request-id': 'id-1' });
  });
});

describe('a Headers object of another realm', () => {
  it('is no instance of the local Headers class', () => {
    expect(foreignHeaders([['Content-Type', 'application/json']]) instanceof Headers).toBe(false);
  });

  it('keeps Content-Type through the authorization and the request-ID interceptor', async () => {
    const headers = await sentHeaders(
      (config) => ({ ...config, headers: foreignHeaders([['Content-Type', 'application/json']]) }),
      createAuthInterceptor(() => 'abc'),
      createRequestIdInterceptor(() => 'id-1')
    );

    expect(Object.fromEntries(headers)).toEqual({
      'content-type': 'application/json',
      authorization: 'Bearer abc',
      'x-request-id': 'id-1',
    });
  });

  it('is logged with its credential redacted', async () => {
    const logger = vi.fn();
    const headers = foreignHeaders([
      ['Content-Type', 'application/json'],
      ['Authorization', 'Bearer secret'],
    ]);

    await createLoggingRequestInterceptor(logger)(
      {},
      {
        url: 'https://api.example.com/v1/x',
        method: 'GET',
        headers: headers as unknown as Record<string, string>,
        attempt: 0,
        metadata: {},
      }
    );

    expect(logger).toHaveBeenCalledWith(
      '[API Request] GET https://api.example.com/v1/x',
      expect.objectContaining({ headers: { 'content-type': 'application/json', authorization: '[REDACTED]' } })
    );
  });
});

describe('createLoggingRequestInterceptor after other interceptors', () => {
  const CALL_HEADERS = { 'X-Tenant': 't1', 'X-Trace': 'old' };

  /**
   * Sends one GET with CALL_HEADERS through the interceptors and a logger
   * registered last. Returns the headers logged and those fetch got, both with
   * their names in lower case.
   */
  async function loggedAndSent(...interceptors: RequestInterceptor[]) {
    const fetch = vi.fn((_url: string, _init?: RequestInit) =>
      Promise.resolve(new Response('{}', { status: 200, headers: { 'Content-Type': 'application/json' } }))
    );
    const logger = vi.fn();
    const client = new ApiClient({ baseUrl: 'https://api.example.com', fetch: fetch as unknown as typeof globalThis.fetch });
    [...interceptors, createLoggingRequestInterceptor(logger)].forEach((interceptor) => client.addRequestInterceptor(interceptor));

    await client.get('/v1/ca/info', { headers: CALL_HEADERS });

    expect(fetch).toHaveBeenCalledTimes(1);
    expect(logger).toHaveBeenCalledTimes(1);
    const { headers } = logger.mock.calls[0]?.[1] as { headers: [string, string][] | Record<string, string> };
    return {
      logged: Object.fromEntries(new Headers(headers)),
      sent: Object.fromEntries(new Headers(fetch.mock.calls[0]?.[1]?.headers)),
    };
  }

  it('logs the request ID and the redacted authorization header they set', async () => {
    const { logged, sent } = await loggedAndSent(
      createRequestIdInterceptor(() => 'id-1'),
      createAuthInterceptor(() => 'abc')
    );

    expect(sent).toMatchObject({ 'x-tenant': 't1', 'x-request-id': 'id-1', authorization: 'Bearer abc' });
    expect(logged).toEqual({ ...sent, authorization: '[REDACTED]' });
  });

  it.each(forms)('logs the headers they leave as %s', async (_name, form) => {
    const { logged, sent } = await loggedAndSent((config) => ({
      ...config,
      headers: form([
        ['X-Request-ID', 'id-1'],
        ['Authorization', 'Bearer abc'],
      ]),
    }));

    expect(sent).toEqual({ 'x-request-id': 'id-1', authorization: 'Bearer abc' });
    expect(logged).toEqual({ 'x-request-id': 'id-1', authorization: '[REDACTED]' });
  });

  it('logs the new value of a header they replace', async () => {
    const { logged, sent } = await loggedAndSent((config) => ({
      ...config,
      headers: { ...(config.headers as Record<string, string>), 'X-Trace': 'new' },
    }));

    expect(sent['x-trace']).toBe('new');
    expect(logged).toEqual(sent);
  });

  it('logs the headers of the call as the only interceptor', async () => {
    const { logged, sent } = await loggedAndSent();

    expect(logged).toMatchObject({ 'x-tenant': 't1', 'x-trace': 'old' });
    expect(logged).toEqual(sent);
  });
});

describe('createRetryAfterInterceptor', () => {
  it.each<[string, string | number]>([
    ['0', 0],
    ['30', 30],
    ['Wed, 21 Oct 2026 07:28:00 GMT', 'Wed, 21 Oct 2026 07:28:00 GMT'],
  ])('reports Retry-After %s', async (header, expected) => {
    const fetch = vi.fn(() =>
      Promise.resolve(
        new Response(JSON.stringify({ code: 429, success: false, error: 'slow down' }), {
          status: 429,
          headers: { 'Content-Type': 'application/json', 'Retry-After': header },
        })
      )
    );
    const client = new ApiClient({
      baseUrl: 'https://api.example.com',
      fetch: fetch as unknown as typeof globalThis.fetch,
      retry: { maxRetries: 0 },
    });
    client.addResponseInterceptor(createRetryAfterInterceptor());

    const response = await client.get('/v1/ca/info');

    expect(response.success).toBe(false);
    expect(response.error?.details?.context?.['retryAfterSeconds']).toBe(expected);
  });
});
