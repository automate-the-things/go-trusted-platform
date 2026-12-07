import * as React from "react";
import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

// #2033 slice 7: the platform services page reads the health listing through
// usePlatform (network boundary, mocked here) only when the server offers
// GET /api/v1/platform/health, and gates its Refresh on that read.

const { platform, toast, capability, caps } = vi.hoisted(() => ({
  platform: { getHealth: vi.fn() },
  toast: vi.fn(),
  capability: vi.fn(),
  caps: { loading: false },
}));

vi.mock("@/hooks", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/hooks")>()),
  usePlatform: () => platform,
  useToast: () => ({ toast }),
}));

vi.mock("@/hooks/use-capabilities", () => ({
  useCapabilities: () => ({ loading: caps.loading, error: undefined, capability }),
}));

// The service-control card gates its own start/stop controls (its own test).
vi.mock("@/components/features/platform/platform-service-control-card", () => ({
  PlatformServiceControlCard: () => <div data-testid="service-control-card" />,
}));

import ServicesPage from "./page";

const HEALTH_OP = "GET /api/v1/platform/health";
const REASON = "not-configured: platform";

beforeEach(() => {
  platform.getHealth.mockReset();
  platform.getHealth.mockResolvedValue({
    data: { health: { healthy: true, services: [{ name: "ca-service", healthy: true, latencyMs: 2 }] } },
  });
  toast.mockReset();
  caps.loading = false;
  capability.mockReset();
  capability.mockImplementation(() => ({ enabled: true }));
});

afterEach(() => {
  cleanup();
});

describe("ServicesPage capability gate", () => {
  it("shows the not-enabled card and reads nothing when GET /api/v1/platform/health is not offered", async () => {
    capability.mockImplementation((op: string) => (op === HEALTH_OP ? { enabled: false, reason: REASON } : { enabled: true }));
    render(<ServicesPage />);

    const card = await screen.findByTestId("platform-services-not-enabled");
    expect(card.textContent).toContain(REASON);
    expect(platform.getHealth).not.toHaveBeenCalled();
    const refresh = screen.getByRole("button", { name: "Refresh" }) as HTMLButtonElement;
    expect(refresh.disabled).toBe(true);
    expect(refresh.getAttribute("title")).toBe(REASON);
    expect(refresh.getAttribute("data-capability-op")).toBe(HEALTH_OP);
  });

  it("reads nothing while the capabilities load", async () => {
    caps.loading = true;
    render(<ServicesPage />);

    expect(await screen.findByText("Loading services...")).toBeTruthy();
    expect(screen.queryByTestId("platform-services-not-enabled")).toBeNull();
    expect(platform.getHealth).not.toHaveBeenCalled();
  });

  it("reads the services and leaves Refresh enabled when the server offers the read", async () => {
    render(<ServicesPage />);

    expect(await screen.findByText("Ca Service")).toBeTruthy();
    expect(capability).toHaveBeenCalledWith(HEALTH_OP);
    expect(screen.queryByTestId("platform-services-not-enabled")).toBeNull();
    const refresh = screen.getByRole("button", { name: "Refresh" }) as HTMLButtonElement;
    expect(refresh.disabled).toBe(false);
    expect(refresh.getAttribute("data-capability-enabled")).toBe("true");
  });
});
