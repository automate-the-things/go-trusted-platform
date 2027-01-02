/**
 * Request and response interceptor types and utilities
 */

import type { ApiResponse } from '../types/api.js';

/**
 * Request context passed to interceptors
 */
export interface RequestContext {
  /** Request URL */
  url: string;
  /** HTTP method */
  method: string;
  /** Request headers */
  headers: Record<string, string>;
  /** Request body (if any) */
  body?: unknown;
  /** Retry attempt number (0 for initial request) */
  attempt: number;
  /** Custom metadata that can be passed between interceptors */
  metadata: Record<string, unknown>;
}

/**
 * Response context passed to interceptors
 */
export interface ResponseContext<T> {
  /** Original request context */
  request: RequestContext;
  /** API response */
  response: ApiResponse<T>;
  /** Raw fetch response (if available) */
  rawResponse?: Response;
  /** Response time in milliseconds */
  durationMs: number;
}

/**
 * Request interceptor function type
 *
 * Can modify the RequestInit before the request is made.
 * Can be async to support operations like token refresh.
 */
export type RequestInterceptor = (
  config: RequestInit,
  context: RequestContext
) => RequestInit | Promise<RequestInit>;

/**
 * Response interceptor function type
 *
 * Can modify or replace the response.
 * Useful for logging, error transformation, etc.
 */
export type ResponseInterceptor = <T>(
  response: ApiResponse<T>,
  context: ResponseContext<T>
) => ApiResponse<T> | Promise<ApiResponse<T>>;

/**
 * Error interceptor function type
 *
 * Called when an error occurs during the request.
 * Can transform or recover from errors.
 */
export type ErrorInterceptor = (error: Error, context: RequestContext) => Error | Promise<Error>;

/**
 * Interceptor registration handle
 */
export interface InterceptorHandle {
  /** Unique identifier for this interceptor */
  id: number;
  /** Removes this interceptor */
  remove: () => void;
}

/**
 * Interceptor manager for handling request/response interceptors
 */
export class InterceptorManager<T> {
  private interceptors: Map<number, T> = new Map();
  private nextId = 0;

  /**
   * Adds an interceptor
   * @returns Handle to remove the interceptor
   */
  add(interceptor: T): InterceptorHandle {
    const id = this.nextId++;
    this.interceptors.set(id, interceptor);

    return {
      id,
      remove: () => {
        this.interceptors.delete(id);
      },
    };
  }

  /**
   * Removes an interceptor by ID
   */
  remove(id: number): boolean {
    return this.interceptors.delete(id);
  }

  /**
   * Clears all interceptors
   */
  clear(): void {
    this.interceptors.clear();
  }

  /**
   * Returns all registered interceptors in order
   */
  getAll(): T[] {
    return Array.from(this.interceptors.values());
  }

  /**
   * Returns the number of registered interceptors
   */
  get size(): number {
    return this.interceptors.size;
  }
}

/** Paths whose request body is an unseal key, or carries one: a barrier's init takes the passphrase that unseals it. */
const UNSEAL_SECRET_PATH = /\/(?:unseal|barrier\/init)\/?(?:[?#]|$)/;

/** Headers whose value is a credential, in any letter case. */
const CREDENTIAL_HEADER = /^(?:proxy-)?authorization$|^cookie$|^x-auth-token$|api[-_]?key/i;

/** The forms fetch takes headers in. */
type HeaderInput = Headers | [string, string][] | Record<string, string>;

/**
 * Tells the forms that iterate over pairs from a plain record. It does not ask
 * for the Headers class: a Headers object of another realm, such as an iframe,
 * is no instance of the local one.
 */
function isIterable(headers: HeaderInput): headers is Headers | [string, string][] {
  return typeof (headers as Partial<Iterable<unknown>>)[Symbol.iterator] === 'function';
}

/**
 * Copies headers for the log with every credential replaced by '[REDACTED]'.
 * The headers passed in are not changed.
 */
function redactHeaders(headers: HeaderInput): [string, string][] | Record<string, string> {
  const redact = ([name, value]: [string, string]): [string, string] => [
    name,
    CREDENTIAL_HEADER.test(name) ? '[REDACTED]' : value,
  ];
  if (Array.isArray(headers)) {
    return headers.map(redact);
  }
  const entries = isIterable(headers) ? Array.from(headers) : Object.entries(headers);
  return Object.fromEntries(entries.map(redact));
}

/**
 * Creates a logging request interceptor.
 *
 * The body of an unseal request and of a barrier init is logged as
 * '[REDACTED]': it holds the key that opens the barrier. So are the values
 * of the headers that carry a credential.
 *
 * The headers logged are those of the request as the interceptors before this
 * one left it, so register it last to log what is sent.
 */
export function createLoggingRequestInterceptor(
  logger: (message: string, data?: unknown) => void = console.log
): RequestInterceptor {
  return (config, context) => {
    logger(`[API Request] ${context.method} ${context.url}`, {
      // The context holds the headers from before the interceptors ran.
      headers: redactHeaders(config.headers ?? context.headers),
      body: context.body !== undefined && UNSEAL_SECRET_PATH.test(context.url) ? '[REDACTED]' : context.body,
      attempt: context.attempt,
    });
    return config;
  };
}

/**
 * Creates a logging response interceptor
 */
export function createLoggingResponseInterceptor(
  logger: (message: string, data?: unknown) => void = console.log
): ResponseInterceptor {
  return (response, context) => {
    const status = response.success ? 'SUCCESS' : 'ERROR';
    logger(`[API Response] ${status} ${context.request.method} ${context.request.url}`, {
      success: response.success,
      durationMs: context.durationMs,
      error: response.error,
    });
    return response;
  };
}

/**
 * Returns headers, in any form fetch accepts, as a record with name set to
 * value. An earlier value of name is dropped, whatever the case of its key:
 * fetch would join the two into one header.
 */
function withHeader(headers: HeadersInit | undefined, name: string, value: string): Record<string, string> {
  const given = headers ?? {};
  // A Headers object joins repeated pairs, as fetch does; a record keeps its keys as written.
  const entries = isIterable(given) ? Array.from(new Headers(given)) : Object.entries(given);
  const rest = entries.filter(([key]) => key.toLowerCase() !== name.toLowerCase());

  return { ...Object.fromEntries(rest), [name]: value };
}

/**
 * Creates an authorization header interceptor
 */
export function createAuthInterceptor(getToken: () => string | Promise<string>): RequestInterceptor {
  return async (config, _context) => {
    const token = await getToken();

    return { ...config, headers: withHeader(config.headers, 'Authorization', `Bearer ${token}`) };
  };
}

/**
 * Creates a request ID interceptor
 */
export function createRequestIdInterceptor(generateId: () => string = () => crypto.randomUUID()): RequestInterceptor {
  return (config, context) => {
    const requestId = generateId();
    context.metadata['requestId'] = requestId;

    return { ...config, headers: withHeader(config.headers, 'X-Request-ID', requestId) };
  };
}

/**
 * Creates a retry-after response interceptor
 *
 * Extracts Retry-After header and adds it to the response metadata
 */
export function createRetryAfterInterceptor(): ResponseInterceptor {
  return (response, context) => {
    if (context.rawResponse !== undefined) {
      const retryAfter = context.rawResponse.headers.get('Retry-After');
      if (retryAfter !== null) {
        const seconds = parseInt(retryAfter, 10);
        if (response.error !== undefined) {
          response.error.details = {
            ...response.error.details,
            context: {
              ...response.error.details?.context,
              retryAfterSeconds: Number.isNaN(seconds) ? retryAfter : seconds,
            },
          };
        }
      }
    }
    return response;
  };
}
