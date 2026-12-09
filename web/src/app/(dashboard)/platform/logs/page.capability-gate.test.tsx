import * as React from "react";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

// #2033 slice 7: the platform logs page reads the logs and the services list
// (fetch, the network boundary, stubbed here) only when the server offers
// each, and gates Refresh on the logs read and Start Stream on the stream.

const { toast, capability, caps } = vi.hoisted(() => ({
  toast: vi.fn(),
  capability: vi.fn(),
  caps: { loading: false },
}));

vi.mock("@/hooks/use-toast", () => ({
  useToast: () => ({ toast }),
}));

vi.mock("@/hooks/use-capabilities", () => ({
  useCapabilities: () => ({ loading: caps.loading, error: undefined, capability }),
}));

vi.mock("@/components/features/platform", () => ({
  LogViewer: ({ logs }: { logs: unknown[] }) => <div data-testid="log-viewer">{`${logs.length} entries`}</div>,
}));

import LogsPage from "./page";

const LOGS_OP = "GET /api/v1/platform/logs";
const SERVICES_OP = "GET /api/v1/platform/logs/services";
const STREAM_OP = "GET /api/v1/platform/logs/stream";
const REASON = "not-configured: platform.logs";

const fetchMock = vi.fn();

function offExcept(off: string[]) {
  capability.mockImplementation((op: string) => (off.includes(op) ? { enabled: false, reason: REASON } : { enabled: true }));
}

function requested(path: string): boolean {
  return fetchMock.mock.calls.some(([url]) => String(url).split("?")[0] === path);
}

beforeEach(() => {
  fetchMock.mockReset();
  fetchMock.mockImplementation(async (url: string) => {
    const body = String(url).startsWith("/api/v1/platform/logs/services")
      ? { services: ["ca-service"] }
      : { entries: [{ ts: "2026-12-07T00:00:00Z", level: "INFO", service: "ca-service", msg: "started" }] };
    return new Response(JSON.stringify(body), { status: 200, headers: { "Content-Type": "application/json" } });
  });
  vi.stubGlobal("fetch", fetchMock);
  toast.mockReset();
  caps.loading = false;
  capability.mockReset();
  capability.mockImplementation(() => ({ enabled: true }));
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("LogsPage capability gate", () => {
  it("shows the not-enabled card and reads no logs when GET /api/v1/platform/logs is not offered", async () => {
    offExcept([LOGS_OP]);
    render(<LogsPage />);

    const card = await screen.findByTestId("platform-logs-not-enabled");
    expect(card.textContent).toContain("not enabled on this server");
    expect(card.textContent).toContain(REASON);
    expect(requested("/api/v1/platform/logs")).toBe(false);
    const refresh = screen.getByRole("button", { name: "Refresh" }) as HTMLButtonElement;
    expect(refresh.disabled).toBe(true);
    expect(refresh.getAttribute("title")).toBe(REASON);
    expect(refresh.getAttribute("data-capability-op")).toBe(LOGS_OP);
  });

  it("reads nothing while the capabilities load", () => {
    caps.loading = true;
    render(<LogsPage />);

    expect(screen.queryByTestId("platform-logs-not-enabled")).toBeNull();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("does not read the services list when its op is not offered, and still reads the logs", async () => {
    offExcept([SERVICES_OP]);
    render(<LogsPage />);

    await waitFor(() => expect(requested("/api/v1/platform/logs")).toBe(true));
    expect(requested("/api/v1/platform/logs/services")).toBe(false);
  });

  it("greys out Start Stream with the reason when the stream op is not offered", async () => {
    offExcept([STREAM_OP]);
    render(<LogsPage />);

    await waitFor(() => expect(requested("/api/v1/platform/logs")).toBe(true));
    const stream = screen.getByRole("button", { name: "Start Stream" }) as HTMLButtonElement;
    expect(stream.disabled).toBe(true);
    expect(stream.getAttribute("title")).toBe(REASON);
    expect(stream.getAttribute("data-capability-op")).toBe(STREAM_OP);
  });

  it("reads the logs and services and leaves the controls enabled when the server offers them", async () => {
    render(<LogsPage />);

    expect(await screen.findByText("1 entries")).toBeTruthy();
    expect(requested("/api/v1/platform/logs/services")).toBe(true);
    expect(screen.queryByTestId("platform-logs-not-enabled")).toBeNull();
    const refresh = screen.getByRole("button", { name: "Refresh" }) as HTMLButtonElement;
    expect(refresh.disabled).toBe(false);
    expect(refresh.getAttribute("data-capability-enabled")).toBe("true");
    const stream = screen.getByRole("button", { name: "Start Stream" }) as HTMLButtonElement;
    expect(stream.disabled).toBe(false);
    expect(stream.getAttribute("data-capability-enabled")).toBe("true");
  });
});
