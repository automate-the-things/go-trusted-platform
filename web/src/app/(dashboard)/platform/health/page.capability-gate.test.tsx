import * as React from "react";
import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

// #2033 slice 7: the platform health page reads the health, metrics and system
// endpoints through usePlatform (network boundary, mocked here) only when the
// server offers each, and gates Refresh and auto-refresh on the health read.

const { platform, toast, capability, caps } = vi.hoisted(() => ({
  platform: { getHealth: vi.fn(), getMetrics: vi.fn(), getSystemInfo: vi.fn() },
  toast: vi.fn(),
  capability: vi.fn(),
  caps: { loading: false },
}));

vi.mock("@/hooks", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/hooks")>()),
  usePlatform: () => platform,
}));

vi.mock("@/hooks/use-toast", () => ({
  useToast: () => ({ toast }),
}));

vi.mock("@/hooks/use-capabilities", () => ({
  useCapabilities: () => ({ loading: caps.loading, error: undefined, capability }),
}));

// The composed platform cards read and gate on their own (their own tests).
vi.mock("@/components/features/platform/platform-version-card", () => ({ PlatformVersionCard: () => null }));
vi.mock("@/components/features/platform/platform-probes-card", () => ({ PlatformProbesCard: () => null }));
vi.mock("@/components/features/platform/platform-entity-types-card", () => ({ PlatformEntityTypesCard: () => null }));
vi.mock("@/components/features/platform/platform-shutdown-card", () => ({ PlatformShutdownCard: () => null }));

import HealthPage from "./page";

const HEALTH_OP = "GET /api/v1/platform/health";
const METRICS_OP = "GET /api/v1/platform/metrics";
const SYSTEM_OP = "GET /api/v1/platform/system";
const REASON = "blocked: integration";

function offExcept(off: string[]) {
  capability.mockImplementation((op: string) => (off.includes(op) ? { enabled: false, reason: REASON } : { enabled: true }));
}

beforeEach(() => {
  for (const fn of Object.values(platform)) fn.mockReset();
  platform.getHealth.mockResolvedValue({
    data: { health: { healthy: true, timestamp: "2026-12-07T00:00:00Z", services: [{ name: "ca-service", healthy: true, latencyMs: 2 }] } },
  });
  platform.getMetrics.mockResolvedValue({ data: { metrics: { cpuUsagePercent: 10, activeConnections: 7 } } });
  platform.getSystemInfo.mockResolvedValue({ data: { system: { num_cpus: 4, total_memory_mb: 1024 } } });
  toast.mockReset();
  caps.loading = false;
  capability.mockReset();
  capability.mockImplementation(() => ({ enabled: true }));
});

afterEach(() => {
  cleanup();
});

describe("HealthPage capability gate", () => {
  it("shows the not-enabled card and reads no health when GET /api/v1/platform/health is not offered", async () => {
    offExcept([HEALTH_OP]);
    render(<HealthPage />);

    const card = await screen.findByTestId("platform-health-not-enabled");
    expect(card.textContent).toContain(REASON);
    expect(platform.getHealth).not.toHaveBeenCalled();
    const refresh = screen.getByRole("button", { name: "Refresh" }) as HTMLButtonElement;
    expect(refresh.disabled).toBe(true);
    expect(refresh.getAttribute("title")).toBe(REASON);
    expect(refresh.getAttribute("data-capability-op")).toBe(HEALTH_OP);
    const toggle = screen.getByRole("switch") as HTMLButtonElement;
    expect(toggle.disabled).toBe(true);
    expect(toggle.getAttribute("title")).toBe(REASON);
  });

  it("reads nothing while the capabilities load", () => {
    caps.loading = true;
    render(<HealthPage />);

    expect(screen.queryByTestId("platform-health-not-enabled")).toBeNull();
    expect(platform.getHealth).not.toHaveBeenCalled();
    expect(platform.getMetrics).not.toHaveBeenCalled();
    expect(platform.getSystemInfo).not.toHaveBeenCalled();
  });

  it("does not read the metrics or system info when their ops are not offered, and still shows the health", async () => {
    offExcept([METRICS_OP, SYSTEM_OP]);
    render(<HealthPage />);

    expect(await screen.findByText("Services")).toBeTruthy();
    expect(platform.getHealth).toHaveBeenCalled();
    expect(platform.getMetrics).not.toHaveBeenCalled();
    expect(platform.getSystemInfo).not.toHaveBeenCalled();
  });

  it("reads every endpoint and leaves the controls enabled when the server offers them", async () => {
    render(<HealthPage />);

    expect(await screen.findByText("Services")).toBeTruthy();
    expect(platform.getMetrics).toHaveBeenCalled();
    expect(platform.getSystemInfo).toHaveBeenCalled();
    expect(screen.queryByTestId("platform-health-not-enabled")).toBeNull();
    const refresh = screen.getByRole("button", { name: "Refresh" }) as HTMLButtonElement;
    expect(refresh.disabled).toBe(false);
    expect(refresh.getAttribute("data-capability-enabled")).toBe("true");
    expect((screen.getByRole("switch") as HTMLButtonElement).disabled).toBe(false);
  });
});
