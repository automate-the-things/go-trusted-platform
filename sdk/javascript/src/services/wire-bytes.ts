/**
 * protobuf bytes fields on the protojson wire, which are base64.
 */

/** Encodes text, such as a PEM document, as the base64 of its UTF-8 bytes. */
export function encodeTextBytes(text: string): string {
  return btoa(Array.from(new TextEncoder().encode(text), (byte) => String.fromCharCode(byte)).join(''));
}

/** Decodes the base64 of UTF-8 text. */
export function decodeTextBytes(base64: string): string {
  return new TextDecoder().decode(Uint8Array.from(atob(base64), (char) => char.charCodeAt(0)));
}
