import * as React from "react";
import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

// #2033 slice 7: the TPM status page reads GET /api/v1/tpm/info and the EK,
// SRK, IAK and IDevID probes through useTPM and useIDevID (network boundary,
// mocked here) only when the server offers each, and gates Refresh on the info
// read.

const { tpm, idevid, toast, capability, caps } = vi.hoisted(() => ({
  tpm: { getInfo: vi.fn(), getEK: vi.fn(), getSRK: vi.fn() },
  idevid: { getIAKInfo: vi.fn(), hasIDevID: vi.fn() },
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

vi.mock("@/hooks/use-capabilities", () => ({
  useCapabilities: () => ({ loading: caps.loading, error: undefined, capability }),
}));

// The certificate hook and the LDevID / IAK certificate cards (#2055) read
// through the SDK's own hooks and have their own tests; this gate test
// covers the page's info and key probes.
vi.mock("@/hooks/use-idevid-certs", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/hooks/use-idevid-certs")>()),
  useIDevIDCerts: () => ({
    installIDevIDCertificate: vi.fn(),
    installIAKCertificate: vi.fn(),
    deleteIAKCertificate: vi.fn(),
  }),
}));
vi.mock("@/components/features/idevid/ldevid-card", () => ({ LDevIDCard: () => null }));
vi.mock("@/components/features/idevid/iak-cert-actions-card", () => ({ IAKCertActionsCard: () => null }));

import TPMStatusPage from "./page";

const INFO_OP = "GET /api/v1/tpm/info";
const EK_OP = "GET /api/v1/tpm/ek";
const SRK_OP = "GET /api/v1/tpm/srk";
const IAK_OP = "GET /api/v1/idevid/iak";
// The page probes IDevID presence through HasIDevID (#2170), not the info read.
const IDEVID_OP = "GET /api/v1/idevid/exists";
const REASON = "not-configured: tpm";

function offExcept(off: string[]) {
  capability.mockImplementation((op: string) => (off.includes(op) ? { enabled: false, reason: REASON } : { enabled: true }));
}

beforeEach(() => {
  for (const fn of [...Object.values(tpm), ...Object.values(idevid)]) fn.mockReset();
  tpm.getInfo.mockResolvedValue({ data: { version: "TPM_VERSION_2_0", capabilities: [], properties: {} } });
  tpm.getEK.mockResolvedValue({ data: { publicKey: "ek" } });
  tpm.getSRK.mockResolvedValue({ data: { publicKey: "srk" } });
  idevid.getIAKInfo.mockResolvedValue({ data: { keyInfo: {} } });
  idevid.hasIDevID.mockResolvedValue({ data: {} });
  toast.mockReset();
  caps.loading = false;
  capability.mockReset();
  capability.mockImplementation(() => ({ enabled: true }));
});

afterEach(() => {
  cleanup();
});

describe("TPMStatusPage capability gate", () => {
  it("shows the not-enabled card and reads nothing when GET /api/v1/tpm/info is not offered", async () => {
    offExcept([INFO_OP, EK_OP, SRK_OP, IAK_OP, IDEVID_OP]);
    render(<TPMStatusPage />);

    const card = await screen.findByTestId("tpm-status-not-enabled");
    expect(card.textContent).toContain(REASON);
    expect(tpm.getInfo).not.toHaveBeenCalled();
    expect(tpm.getEK).not.toHaveBeenCalled();
    expect(idevid.hasIDevID).not.toHaveBeenCalled();
  });

  it("reads nothing while the capabilities load", () => {
    caps.loading = true;
    render(<TPMStatusPage />);

    expect(screen.queryByTestId("tpm-status-not-enabled")).toBeNull();
    expect(tpm.getInfo).not.toHaveBeenCalled();
    expect(tpm.getSRK).not.toHaveBeenCalled();
    expect(idevid.getIAKInfo).not.toHaveBeenCalled();
  });

  it("skips the key probes the server does not offer and still shows the status", async () => {
    offExcept([EK_OP, SRK_OP, IAK_OP, IDEVID_OP]);
    render(<TPMStatusPage />);

    expect(await screen.findByText("TPM 2.0")).toBeTruthy();
    expect(tpm.getInfo).toHaveBeenCalled();
    expect(tpm.getEK).not.toHaveBeenCalled();
    expect(tpm.getSRK).not.toHaveBeenCalled();
    expect(idevid.getIAKInfo).not.toHaveBeenCalled();
    expect(idevid.hasIDevID).not.toHaveBeenCalled();
    expect(screen.getByText("No EK")).toBeTruthy();
  });

  it("reads every endpoint and leaves Refresh enabled when the server offers them", async () => {
    render(<TPMStatusPage />);

    expect(await screen.findByText("EK Present")).toBeTruthy();
    expect(idevid.getIAKInfo).toHaveBeenCalled();
    expect(idevid.hasIDevID).toHaveBeenCalled();
    const refresh = screen.getByRole("button", { name: "Refresh" }) as HTMLButtonElement;
    expect(refresh.disabled).toBe(false);
    expect(refresh.getAttribute("data-capability-op")).toBe(INFO_OP);
    expect(refresh.getAttribute("data-capability-enabled")).toBe("true");
  });
});
