"use client";

import { useMutation, useTPM } from "trusted-platform-sdk";
import type {
  CreateAKRequest,
  CreateEKRequest,
  DeleteAKRequest,
  DeleteEKRequest,
  CreateSRKRequest,
  DeleteSRKRequest,
  ImportEKCertificateRequest,
  ExtendPCRRequest,
  GetRandomRequest,
  CertifyRequest,
  TPMActivateCredentialRequest,
  TPMClearRequest,
  TPMMakeCredentialRequest,
  TPMProvisionRequest,
} from "trusted-platform-sdk";

/**
 * Mutations for the TPM operations that change or draw on TPM state:
 * PCR extend, MakeCredential, ActivateCredential and GetRandom (#1725),
 * and the admin page's reads and writes: GetCapabilities,
 * GetPlatformAttributes, Provision, Clear, CreateAK and DeleteAK (#2068).
 */
export function useTPMOps() {
  const tpm = useTPM();
  const extendPCR = useMutation((req: ExtendPCRRequest) => tpm.extendPCR(req));
  const makeCredential = useMutation((req: TPMMakeCredentialRequest) =>
    tpm.makeCredential(req)
  );
  const activateCredential = useMutation((req: TPMActivateCredentialRequest) =>
    tpm.activateCredential(req)
  );
  const getRandom = useMutation((req: GetRandomRequest) => tpm.getRandom(req));
  // certify has the IAK certify a key at its persistent handle (#2068).
  const certify = useMutation((req: CertifyRequest) => tpm.certify(req));
  // getAK reads the platform AK; its name fills the credential page (#2069).
  const getAK = useMutation(() => tpm.getAK());
  // A refused capabilities read (no TPM) is the server's answer: show it at
  // once rather than retry it with backoff.
  const getCapabilities = useMutation(() => tpm.getCapabilities({ retry: { maxRetries: 0 } }));
  const getPlatformAttributes = useMutation(() => tpm.getPlatformAttributes());
  const provision = useMutation((req: TPMProvisionRequest) => tpm.provision(req));
  const clear = useMutation((req: TPMClearRequest) => tpm.clear(req));
  const createAK = useMutation((req: CreateAKRequest) => tpm.createAK(req));
  const deleteAK = useMutation((req: DeleteAKRequest) => tpm.deleteAK(req));
  const createEK = useMutation((req: CreateEKRequest) => tpm.createEK(req));
  const deleteEK = useMutation((req: DeleteEKRequest) => tpm.deleteEK(req));
  const createSRK = useMutation((req: CreateSRKRequest) => tpm.createSRK(req));
  const deleteSRK = useMutation((req: DeleteSRKRequest) => tpm.deleteSRK(req));
  const importEKCertificate = useMutation((req: ImportEKCertificateRequest) => tpm.importEKCertificate(req));
  return {
    importEKCertificate,
    createSRK,
    deleteSRK,
    createEK,
    deleteEK,
    extendPCR,
    makeCredential,
    activateCredential,
    getRandom,
    certify,
    getAK,
    getCapabilities,
    getPlatformAttributes,
    provision,
    clear,
    createAK,
    deleteAK,
  };
}

/** Base64 of a UTF-8 string. */
export function textToBase64(text: string): string {
  const bytes = new TextEncoder().encode(text);
  let bin = "";
  bytes.forEach((b) => {
    bin += String.fromCharCode(b);
  });
  return btoa(bin);
}

/** Lower-case hex of base64 bytes; empty for an invalid input. */
export function base64ToHex(b64: string): string {
  try {
    return Array.from(atob(b64), (c) =>
      c.charCodeAt(0).toString(16).padStart(2, "0")
    ).join("");
  } catch {
    return "";
  }
}
