import * as React from "react";
import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

// #2033 slice 7: the TPM event log page reads GET /api/v1/tpm/eventlog through
// useTPM (network boundary, mocked here) only when the server offers it.

const { tpm, toast, capability, caps } = vi.hoisted(() => ({
  tpm: { getEventLog: vi.fn() },
  toast: vi.fn(),
  capability: vi.fn(),
  caps: { loading: false },
}));

vi.mock("@/hooks", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/hooks")>()),
  useTPM: () => tpm,
  useToast: () => ({ toast }),
}));

vi.mock("@/hooks/use-capabilities", () => ({
  useCapabilities: () => ({ loading: caps.loading, error: undefined, capability }),
}));

import TPMEventLogPage from "./page";

const EVENTLOG_OP = "GET /api/v1/tpm/eventlog";
const REASON = "not-configured: tpm";

beforeEach(() => {
  tpm.getEventLog.mockReset();
  tpm.getEventLog.mockResolvedValue({ data: { entries: [], eventLog: "AAAA", eventCount: 3, format: "tcg2" } });
  toast.mockReset();
  caps.loading = false;
  capability.mockReset();
  capability.mockImplementation(() => ({ enabled: true }));
});

afterEach(() => {
  cleanup();
});

describe("TPMEventLogPage capability gate", () => {
  it("shows the not-enabled card and reads nothing when GET /api/v1/tpm/eventlog is not offered", async () => {
    capability.mockImplementation((op: string) => (op === EVENTLOG_OP ? { enabled: false, reason: REASON } : { enabled: true }));
    render(<TPMEventLogPage />);

    const card = await screen.findByTestId("tpm-eventlog-not-enabled");
    expect(card.textContent).toContain(REASON);
    expect(tpm.getEventLog).not.toHaveBeenCalled();
    expect(screen.queryByRole("button", { name: "Refresh" })).toBeNull();
  });

  it("reads nothing while the capabilities load", async () => {
    caps.loading = true;
    render(<TPMEventLogPage />);

    expect(await screen.findByText("Loading event log…")).toBeTruthy();
    expect(screen.queryByTestId("tpm-eventlog-not-enabled")).toBeNull();
    expect(tpm.getEventLog).not.toHaveBeenCalled();
  });

  it("reads the event log and leaves Refresh enabled when the server offers it", async () => {
    render(<TPMEventLogPage />);

    expect(await screen.findByText("Download .bin")).toBeTruthy();
    expect(tpm.getEventLog).toHaveBeenCalled();
    expect(capability).toHaveBeenCalledWith(EVENTLOG_OP);
    const refresh = screen.getByRole("button", { name: "Refresh" }) as HTMLButtonElement;
    expect(refresh.disabled).toBe(false);
    expect(refresh.getAttribute("data-capability-op")).toBe(EVENTLOG_OP);
    expect(refresh.getAttribute("data-capability-enabled")).toBe("true");
  });
});
