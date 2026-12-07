import { act, cleanup, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ApiClient, GatewayService } from "trusted-platform-sdk";

import { GATEWAY_CONSOLE_CREDENTIAL_GAP } from "./gateway-console-gate";
import { GatewayLBNAT64StatusCard } from "./gateway-lb-nat64-status-card";
import { GatewayPerfCountersCard } from "./gateway-perf-counters-card";
import { GatewayPerfFlowsCard } from "./gateway-perf-flows-card";
import { GatewayVIPsCard } from "./gateway-vips-card";

// #2703 review (router.go:804): the gateway routes admit only a scoped
// system-tenant admin credential, which the console's cookie sign-in cannot
// carry (row #1990). Until it can, every gateway route control is held off
// with that reason, even for an admin on a server that enables every op, and
// the console sends no gateway request.

const fetchMock = vi.fn<typeof fetch>();
const gatewayService = new GatewayService(
  new ApiClient({ baseUrl: "https://platform.test/api", fetch: fetchMock, retry: { maxRetries: 0 } })
);

vi.mock("@/hooks", () => ({
  useGateway: () => gatewayService,
  useOptionalAuth: () => ({ user: { roles: ["admin"] } }),
}));

vi.mock("@/hooks/use-capabilities", () => ({
  useCapabilities: () => ({
    loading: false,
    error: undefined,
    capability: () => ({ enabled: true }),
    reload: () => undefined,
  }),
}));

function expectHeldOff(testId: string) {
  const control = screen.getByTestId(testId) as HTMLButtonElement;
  expect(control.disabled).toBe(true);
  expect(control.title).toBe(GATEWAY_CONSOLE_CREDENTIAL_GAP);
  expect(control.getAttribute("data-capability-enabled")).toBe("false");
  expect(control.getAttribute("data-integration-gap")).toBe("true");
}

describe("gateway console credential gate", () => {
  beforeEach(() => {
    fetchMock.mockReset();
  });

  afterEach(() => {
    cleanup();
  });

  it("names the missing scoped credential and its row", () => {
    expect(GATEWAY_CONSOLE_CREDENTIAL_GAP).toContain("#1990");
  });

  it("holds the benchmark run off and sends nothing", async () => {
    render(<GatewayPerfFlowsCard />);
    expectHeldOff("perf-flows-run");
    await act(async () => screen.getByTestId("perf-flows-run").click());
    expect(screen.queryByTestId("perf-flows-dialog")).toBeNull();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("holds the datapath and conntrack reads off and sends nothing", async () => {
    render(<GatewayPerfCountersCard />);
    expectHeldOff("perf-datapath-load");
    expectHeldOff("perf-conntrack-load");
    await act(async () => screen.getByTestId("perf-datapath-load").click());
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("reads no LB or NAT64 status and says why", async () => {
    render(<GatewayLBNAT64StatusCard />);
    await act(async () => undefined);
    expectHeldOff("lb-status-refresh");
    expectHeldOff("nat64-status-refresh");
    expect(screen.getByTestId("lb-status-unavailable").textContent).toContain(GATEWAY_CONSOLE_CREDENTIAL_GAP);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("lists no VIPs, holds the add off and says why", async () => {
    render(<GatewayVIPsCard />);
    await act(async () => undefined);
    expectHeldOff("vip-add");
    expect(screen.getByTestId("vips-list-unavailable").textContent).toContain(GATEWAY_CONSOLE_CREDENTIAL_GAP);
    expect(fetchMock).not.toHaveBeenCalled();
  });
});
