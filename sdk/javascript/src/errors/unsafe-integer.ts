/**
 * Thrown when a 64-bit integer the server answered has no exact number:
 * it is beyond Number.MAX_SAFE_INTEGER, or not a decimal integer at all.
 */
export class UnsafeIntegerError extends Error {
  /** The response field the value came in. */
  public readonly field: string;
  /** The value as it was on the wire. */
  public readonly value: unknown;

  constructor(field: string, value: unknown) {
    super(`${field}: ${JSON.stringify(value)} is not an integer a number can hold exactly`);
    this.name = 'UnsafeIntegerError';
    this.field = field;
    this.value = value;
  }
}
