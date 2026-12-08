import * as React from "react";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

// #2033 slice 7: the TPM keys page reads the EK, SRK (SSRK and PSRK), IAK and
// IDevID through useTPM and useIDevID (network boundary, mocked here) only when
// the server offers each read, and shows the not-enabled state when it offers
// none of them.

const { tpm, idevid, toast, capability, caps } = vi.hoisted(() => ({
  tpm: { getEK: vi.fn(), getSRK: vi.fn(), getEKCertificate: vi.fn() },
  idevid: { getIAKInfo: vi.fn(), getIDevIDInfo: vi.fn(), getIAKCertificate: vi.fn(), getIDevIDCertificate: vi.fn() },
  toast: vi.fn(),
  capability: vi.fn(),
  caps: { loading: false },
}));

vi.mock("@/hooks", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/hooks")>()),
  useTPM: () => tpm,
  useIDevID: () => idevid,
  useToast: () => ({ toast }),
}));

// The certify card (#2068) reads through the SDK's own useTPM and has its
// own tests; this gate test covers the page's key reads.
vi.mock("@/components/features/tpm/tpm-certify-card", () => ({ TPMCertifyCard: () => null }));

vi.mock("@/hooks/use-tpm-key-lifecycle", async (importOriginal) => ({
  parseHandle: (await importOriginal<typeof import("@/hooks/use-tpm-key-lifecycle")>()).parseHandle,
  useTPMKeyLifecycle: () => ({
    createEK: vi.fn(),
    deleteEK: vi.fn(),
    importEKCertificate: vi.fn(),
    createSRK: vi.fn(),
    deleteSRK: vi.fn(),
  }),
}));

vi.mock("@/hooks/use-capabilities", () => ({
  useCapabilities: () => ({ loading: caps.loading, error: undefined, capability }),
}));

import TPMKeysPage from "./page";

const EK_OP = "GET /api/v1/tpm/ek";
const SRK_OP = "GET /api/v1/tpm/srk";
const IAK_OP = "GET /api/v1/idevid/iak";
const IDEVID_OP = "GET /api/v1/idevid/info";
const REASON = "not-configured: tpm";

function offExcept(off: string[]) {
  capability.mockImplementation((op: string) => (off.includes(op) ? { enabled: false, reason: REASON } : { enabled: true }));
}

beforeEach(() => {
  for (const fn of [...Object.values(tpm), ...Object.values(idevid)]) fn.mockReset();
  tpm.getEK.mockResolvedValue({ data: null });
  tpm.getSRK.mockResolvedValue({ data: null });
  idevid.getIAKInfo.mockResolvedValue({ data: null });
  idevid.getIDevIDInfo.mockResolvedValue({ data: null });
  toast.mockReset();
  caps.loading = false;
  capability.mockReset();
  capability.mockImplementation(() => ({ enabled: true }));
});

afterEach(() => {
  cleanup();
});

describe("TPMKeysPage capability gate", () => {
  it("shows the not-enabled card and reads nothing when the server offers no key read", async () => {
    offExcept([EK_OP, SRK_OP, IAK_OP, IDEVID_OP]);
    render(<TPMKeysPage />);

    const card = await screen.findByTestId("tpm-keys-not-enabled");
    expect(card.textContent).toContain(REASON);
    expect(tpm.getEK).not.toHaveBeenCalled();
    expect(tpm.getSRK).not.toHaveBeenCalled();
    expect(idevid.getIAKInfo).not.toHaveBeenCalled();
    expect(idevid.getIDevIDInfo).not.toHaveBeenCalled();
  });

  it("reads nothing while the capabilities load", () => {
    caps.loading = true;
    render(<TPMKeysPage />);

    expect(screen.queryByTestId("tpm-keys-not-enabled")).toBeNull();
    expect(tpm.getEK).not.toHaveBeenCalled();
    expect(tpm.getSRK).not.toHaveBeenCalled();
    expect(idevid.getIAKInfo).not.toHaveBeenCalled();
  });

  it("skips each key read the server does not offer", async () => {
    offExcept([EK_OP, IAK_OP]);
    render(<TPMKeysPage />);

    await waitFor(() => expect(tpm.getSRK).toHaveBeenCalledTimes(2));
    expect(idevid.getIDevIDInfo).toHaveBeenCalled();
    expect(tpm.getEK).not.toHaveBeenCalled();
    expect(idevid.getIAKInfo).not.toHaveBeenCalled();
    expect(screen.queryByTestId("tpm-keys-not-enabled")).toBeNull();
  });

  it("reads every key when the server offers them", async () => {
    render(<TPMKeysPage />);

    await waitFor(() => expect(tpm.getEK).toHaveBeenCalled());
    expect(tpm.getSRK).toHaveBeenCalledTimes(2);
    expect(idevid.getIAKInfo).toHaveBeenCalled();
    expect(idevid.getIDevIDInfo).toHaveBeenCalled();
    expect(capability).toHaveBeenCalledWith(EK_OP);
    expect(screen.queryByTestId("tpm-keys-not-enabled")).toBeNull();
    expect((screen.getByRole("button", { name: "Refresh" }) as HTMLButtonElement)).toBeTruthy();
  });
});
