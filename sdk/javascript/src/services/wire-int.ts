/**
 * 64-bit integers on the protojson wire.
 */

import { UnsafeIntegerError } from '../errors/index.js';

/**
 * Decodes a protojson int64 or uint64, which travels as a decimal string.
 *
 * Overflow policy: a value outside the safe integer range throws
 * UnsafeIntegerError. It is never rounded, and never left a string in a
 * field typed number. A plain JSON number is accepted under the same rule.
 */
export function decodeInt64(field: string, value: unknown): number {
  const decoded = typeof value === 'string' && /^-?\d+$/.test(value) ? Number(value) : value;
  if (typeof decoded !== 'number' || !Number.isSafeInteger(decoded)) {
    throw new UnsafeIntegerError(field, value);
  }
  return decoded;
}

/**
 * Copies a wire message with the named 64-bit fields decoded. A field the
 * message leaves out stays out.
 */
export function decodeInt64Fields<T extends object>(message: T, fields: readonly (keyof T & string)[]): T {
  const decoded: T = { ...message };
  for (const field of fields) {
    if (message[field] !== undefined) {
      decoded[field] = decodeInt64(field, message[field]) as T[typeof field];
    }
  }
  return decoded;
}
