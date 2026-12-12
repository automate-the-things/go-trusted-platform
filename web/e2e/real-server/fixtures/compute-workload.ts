/**
 * A runnable container for the compute real-server specs (#2045).
 *
 * The image holds one file, the static e2e-init helper global setup builds
 * (fixtures/e2e-init, CGO_ENABLED=0), at /e2e-init with /bin/echo linked to
 * it: its entrypoint waits for a signal, and `echo <text>` prints the text.
 * The image is pushed to the daemon's own registry (/v2), so nothing is
 * pulled from a network. A container is created and removed through the SDK.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import type { PlatformClient } from 'trusted-platform-sdk';
import { e2eInitErrorPath, e2eInitPath, e2ePort, stateFile, type ServerState } from '../global-setup';
import { OCI_CONFIG, OCI_LAYER, OCI_MANIFEST, type OCIManifest } from './registry-seed';

const BLOCK = 512;

interface TarEntry {
  name: string;
  type: 'file' | 'dir' | 'symlink';
  mode: number;
  data?: Uint8Array;
  linkname?: string;
}

function writeString(header: Uint8Array, offset: number, length: number, value: string): void {
  const bytes = new TextEncoder().encode(value);
  if (bytes.length > length) {
    throw new Error(`tar: ${value} is longer than ${length} bytes`);
  }
  header.set(bytes, offset);
}

function writeOctal(header: Uint8Array, offset: number, length: number, value: number): void {
  writeString(header, offset, length, value.toString(8).padStart(length - 1, '0') + '\0');
}

/** A ustar archive of entries (uid and gid 0, mtime 0, so the digest is stable). */
export function tarArchive(entries: TarEntry[]): Uint8Array<ArrayBuffer> {
  const parts: Uint8Array[] = [];
  for (const entry of entries) {
    const data = entry.type === 'file' ? (entry.data ?? new Uint8Array()) : new Uint8Array();
    const header = new Uint8Array(BLOCK);
    writeString(header, 0, 100, entry.name);
    writeOctal(header, 100, 8, entry.mode);
    writeOctal(header, 108, 8, 0);
    writeOctal(header, 116, 8, 0);
    writeOctal(header, 124, 12, data.length);
    writeOctal(header, 136, 12, 0);
    header.fill(0x20, 148, 156);
    writeString(header, 156, 1, entry.type === 'file' ? '0' : entry.type === 'dir' ? '5' : '2');
    if (entry.linkname) writeString(header, 157, 100, entry.linkname);
    writeString(header, 257, 6, 'ustar\0');
    writeString(header, 263, 2, '00');
    const sum = header.reduce((acc, b) => acc + b, 0);
    writeString(header, 148, 8, sum.toString(8).padStart(6, '0') + '\0 ');
    parts.push(header);
    if (data.length > 0) {
      const padded = new Uint8Array(Math.ceil(data.length / BLOCK) * BLOCK);
      padded.set(data, 0);
      parts.push(padded);
    }
  }
  parts.push(new Uint8Array(2 * BLOCK));
  const total = parts.reduce((acc, p) => acc + p.length, 0);
  const out = new Uint8Array(total);
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

function sha256Digest(bytes: Uint8Array): string {
  return 'sha256:' + crypto.createHash('sha256').update(bytes).digest('hex');
}

export interface WorkloadImage {
  config: Uint8Array<ArrayBuffer>;
  layer: Uint8Array<ArrayBuffer>;
  manifestBytes: Uint8Array<ArrayBuffer>;
  digests: { config: string; layer: string; manifest: string };
}

/** The OCI image that runs helper (the e2e-init binary) as its entrypoint. */
export function buildWorkloadImage(helper: Uint8Array): WorkloadImage {
  const layer = tarArchive([
    { name: 'e2e-init', type: 'file', mode: 0o755, data: helper },
    { name: 'bin/', type: 'dir', mode: 0o755 },
    { name: 'bin/echo', type: 'symlink', mode: 0o777, linkname: '/e2e-init' },
  ]);
  const layerDigest = sha256Digest(layer);
  const enc = new TextEncoder();
  const config = enc.encode(
    JSON.stringify({
      // The helper is built for this host, so the image says the host's arch.
      architecture: process.arch === 'x64' ? 'amd64' : process.arch,
      os: 'linux',
      config: { Entrypoint: ['/e2e-init'], Labels: { 'e2e.workload': '2045' } },
      // The layer is not compressed, so its diff_id is its digest.
      rootfs: { type: 'layers', diff_ids: [layerDigest] },
    }),
  );
  const manifest: OCIManifest = {
    schemaVersion: 2,
    mediaType: OCI_MANIFEST,
    config: { mediaType: OCI_CONFIG, size: config.length, digest: sha256Digest(config) },
    layers: [{ mediaType: OCI_LAYER, size: layer.length, digest: layerDigest }],
  };
  const manifestBytes = enc.encode(JSON.stringify(manifest));
  return {
    config,
    layer,
    manifestBytes,
    digests: { config: manifest.config.digest, layer: layerDigest, manifest: sha256Digest(manifestBytes) },
  };
}

async function expect201(res: Response, method: string, url: URL): Promise<void> {
  if (res.status === 201) return;
  const text = (await res.text().catch(() => '')).slice(0, 200);
  throw new Error(`workload image: ${method} ${url.pathname} answered ${res.status}: ${text}`);
}

/**
 * Pushes the workload image to the daemon's registry and answers its
 * reference (host:port/name:tag), which the daemon's runtime pulls locally.
 */
export async function pushWorkloadImage(
  fetchFn: typeof fetch,
  baseURL: string,
  name: string,
  tag: string,
  helper: Uint8Array,
): Promise<string> {
  const img = buildWorkloadImage(helper);
  const repo = name.split('/').map(encodeURIComponent).join('/');
  for (const [bytes, digest] of [
    [img.config, img.digests.config],
    [img.layer, img.digests.layer],
  ] as const) {
    const url = new URL(`/v2/${repo}/blobs/uploads/?digest=${encodeURIComponent(digest)}`, baseURL);
    const res = await fetchFn(url.toString(), {
      method: 'POST',
      headers: { 'Content-Type': 'application/octet-stream' },
      body: bytes,
    });
    await expect201(res, 'POST', url);
  }
  const url = new URL(`/v2/${repo}/manifests/${encodeURIComponent(tag)}`, baseURL);
  const res = await fetchFn(url.toString(), {
    method: 'PUT',
    headers: { 'Content-Type': OCI_MANIFEST },
    body: img.manifestBytes,
  });
  await expect201(res, 'PUT', url);
  return `${new URL(baseURL).host}/${name}:${tag}`;
}

/**
 * The e2e-init helper global setup built, or the reason it is missing
 * (the live tests skip with it).
 */
export function workloadHelper(): { helper: Uint8Array } | { reason: string } {
  const file = stateFile(e2ePort());
  if (!fs.existsSync(file)) {
    return { reason: `${file} is missing: global-setup did not start platformd` };
  }
  const dir = (JSON.parse(fs.readFileSync(file, 'utf8')) as ServerState).dir;
  const failed = e2eInitErrorPath(dir);
  if (fs.existsSync(failed)) {
    return { reason: fs.readFileSync(failed, 'utf8') };
  }
  const bin = e2eInitPath(dir);
  if (!fs.existsSync(bin)) {
    return { reason: `${bin} is missing: global-setup did not build the e2e-init helper` };
  }
  return { helper: new Uint8Array(fs.readFileSync(bin)) };
}

/** The server's reason for a refused SDK call. */
export function refusalText(error: { code?: string; message?: string } | undefined): string {
  if (!error) return 'the server answered no data';
  return [error.code, error.message].filter(Boolean).join(': ') || JSON.stringify(error);
}

/** Creates and starts a container of image; answers its id or the server's refusal. */
export async function createWorkload(
  sdk: PlatformClient,
  image: string,
  name: string,
): Promise<{ id: string } | { reason: string }> {
  const res = await sdk.compute.createContainer({
    config: { name, image, labels: { 'e2e.workload': '2045' } },
    start: true,
  });
  if (res.success === false || !res.data?.container?.id) {
    return { reason: refusalText(res.error ?? res.data?.status) };
  }
  return { id: res.data.container.id };
}

/** Removes a container the test created; a refusal is thrown with the reason. */
export async function removeWorkload(sdk: PlatformClient, id: string): Promise<void> {
  const res = await sdk.compute.deleteContainer({ id, force: true });
  if (res.success === false) {
    throw new Error(`could not remove container ${id}: ${refusalText(res.error)}`);
  }
}
