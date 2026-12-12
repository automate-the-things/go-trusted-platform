import { randomBytes } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

/*
 * Stored manifests the real-server specs act on (#2038, UI epic #1665).
 *
 * BuildManifest needs a daemon-managed TPM session the real-server daemon
 * does not have (ErrTPMSessionNotConfigured), so global-setup writes these
 * manifests into the attestation FileStore before platformd starts. The
 * store root is <run dir>/trusted-data/attestation (platformd.test.yaml
 * platform-dir), one <id>.json per manifest under manifests/, in
 * json.MarshalIndent's shape of pkg/attestation/manifest HostManifest: Go
 * field names (no json tags), []byte as base64, time.Time as RFC 3339.
 */

/** The seeded manifests: the verify spec verifies one, the delete spec deletes the other. */
export const SEEDED_MANIFESTS = {
  verify: { id: 'e2e-seed-verify', hostId: 'e2e-seed-verify-host' },
  delete: { id: 'e2e-seed-delete', hostId: 'e2e-seed-delete-host' },
} as const;

/** The on-disk HostManifest of one seeded entry, fresh nonce and Merkle root. */
function storedManifest(entry: { id: string; hostId: string }) {
  return {
    ID: entry.id,
    HostID: entry.hostId,
    Timestamp: new Date().toISOString(),
    Nonce: randomBytes(32).toString('base64'),
    Host: null,
    VMs: null,
    Containers: null,
    MerkleRoot: randomBytes(32).toString('base64'),
    Signature: null,
    SignatureAlgorithm: '',
    Version: '1.0',
    Metadata: { source: 'e2e-seed' },
  };
}

/**
 * The env var the e2e platformd reads the seed directory from. Only a
 * platformd built with the e2e_seed tag (make web-e2e-platformd) reads it
 * (pkg/daemon/commands/attestation_seed_e2e.go); the production binary does not.
 */
export const SEED_DIR_ENV = 'PLATFORMD_ATTESTATION_SEED_DIR';

/** The directory under runDir the seeded manifests are written to. */
export function manifestSeedDir(runDir: string): string {
  return path.join(runDir, 'e2e-seed', 'attestation-manifests');
}

/**
 * Writes every SEEDED_MANIFESTS entry into manifestSeedDir(runDir). platformd,
 * started with SEED_DIR_ENV set to that directory, puts them through the
 * attestation store it serves (the qrdb DAO store on the embedded quicbaas).
 */
export function seedManifests(runDir: string): void {
  const manifestsDir = manifestSeedDir(runDir);
  fs.mkdirSync(manifestsDir, { recursive: true, mode: 0o700 });
  for (const entry of Object.values(SEEDED_MANIFESTS)) {
    const file = path.join(manifestsDir, `${entry.id}.json`);
    fs.writeFileSync(file, JSON.stringify(storedManifest(entry), null, 2), { mode: 0o600 });
  }
}
