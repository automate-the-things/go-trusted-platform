import * as React from "react";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import TimeSeriesPage from "./page";

// #1826: the time series page starts with no metrics (the service has no
// list operation, #2033), lists each metric the operator queries, runs an
// aggregation over the range and bucket the operator picks and deletes a
// metric's data. The client is a stable fake so the real useMutation hook
// runs against it.

const ts = { aggregate: vi.fn(), query: vi.fn(), deleteRange: vi.fn() };
const client = { quicBaaSTimeSeries: ts };
const toast = vi.fn();
const toastResult = { toast };

// The SDK answers with an ApiResponse: data on success, error on refusal.
const ok = (data: unknown) => ({ data });
const refused = (message: string) => ({ error: { code: "REFUSED", message } });

// The server offers every time series op here; the gate is covered in
// page.capability-gate.test.tsx (#2033).
vi.mock("@/hooks/use-capabilities", () => ({
  useCapabilities: () => ({
    loading: false,
    error: undefined,
    capability: () => ({ enabled: true }),
  }),
}));

vi.mock("@/hooks", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/hooks")>()),
  usePlatformClient: () => client,
  useToast: () => toastResult,
}));

// The Radix menu's portal does not settle in jsdom, so row menus render inline.
vi.mock("@/components/ui/dropdown-menu", async (importOriginal) => {
  const Pass = ({ children }: { children?: React.ReactNode }) => <>{children}</>;
  const Item = ({ children, onClick }: { children?: React.ReactNode; onClick?: () => void }) => (
    <button type="button" role="menuitem" onClick={onClick}>
      {children}
    </button>
  );
  return {
    ...(await importOriginal<typeof import("@/components/ui/dropdown-menu")>()),
    DropdownMenu: Pass,
    DropdownMenuTrigger: Pass,
    DropdownMenuContent: Pass,
    DropdownMenuItem: Item,
  };
});

// The Radix select needs pointer capture jsdom lacks, so it renders as a
// native select over the same items; the page's values and handlers are kept.
vi.mock("@/components/ui/select", () => {
  const Pass = ({ children }: { children?: React.ReactNode }) => <>{children}</>;
  const Select = ({ value, onValueChange, children }: { value?: string; onValueChange?: (v: string) => void; children?: React.ReactNode }) => (
    <select value={value} onChange={(e) => onValueChange?.(e.target.value)}>
      {children}
    </select>
  );
  const Item = ({ value, children }: { value: string; children?: React.ReactNode }) => <option value={value}>{children}</option>;
  return { Select, SelectTrigger: () => null, SelectValue: () => null, SelectContent: Pass, SelectItem: Item };
});

function rowFor(name: string): HTMLElement {
  const row = screen.queryAllByText(name).map((el) => el.closest("tr")).find((tr) => tr !== null);
  if (!row) throw new Error(`no table row for ${name}`);
  return row;
}

async function openQueryDialog(metric: string) {
  fireEvent.click(screen.getByRole("button", { name: /Query Data/ }));
  const input = (await screen.findByLabelText("Metric Name")) as HTMLInputElement;
  fireEvent.change(input, { target: { value: metric } });
  return input;
}

// Queries each metric through the Query Data dialog, so the table lists it,
// then closes the dialog.
async function queryMetrics(...names: string[]) {
  const input = await openQueryDialog(names[0]);
  for (const name of names) {
    fireEvent.change(input, { target: { value: name } });
    fireEvent.click(screen.getByRole("button", { name: "Run Query" }));
    await waitFor(() => rowFor(name));
  }
  fireEvent.click(screen.getByRole("button", { name: "Close" }));
  await waitFor(() => expect(screen.queryByLabelText("Metric Name")).toBeNull());
}

function selectRows(...names: string[]) {
  for (const name of names) fireEvent.click(within(rowFor(name)).getByRole("checkbox", { name: "Select row" }));
}

function stat(title: string): string {
  const card = screen.getByText(title).parentElement?.parentElement;
  return card?.querySelector(".text-2xl")?.textContent?.trim() ?? "";
}

function results(n: number) {
  return Array.from({ length: n }, (_, i) => ({
    bucketStart: Date.UTC(2026, 10, 1, i),
    values: { avg: i === 0 ? null : i + 0.5 },
  }));
}

async function openQueryFor(metric: string) {
  fireEvent.click(within(rowFor(metric)).getByRole("menuitem", { name: /Query Data/ }));
  return (await screen.findByLabelText("Metric Name")) as HTMLInputElement;
}

describe("TimeSeriesPage", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    ts.aggregate.mockResolvedValue(ok({ results: results(12), executionTimeMs: 5 }));
    ts.deleteRange.mockResolvedValue(ok({ deletedCount: 7 }));
  });

  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
  });

  it("starts with no metrics and says the service does not list them", async () => {
    render(<TimeSeriesPage />);
    expect(await screen.findByText("Metrics are not listed")).toBeTruthy();
    expect(screen.getByText(/Use Query Data to read a metric by name/)).toBeTruthy();
    expect(screen.queryByText("cpu.usage")).toBeNull();
    expect(screen.queryByText("memory.used")).toBeNull();
    expect(stat("Total Metrics")).toBe("0");
    expect(screen.queryByRole("button", { name: /Refresh/ })).toBeNull();
  });

  it("lists each queried metric once, with what the service does not report as -", async () => {
    render(<TimeSeriesPage />);
    await queryMetrics("cpu.usage", "memory.used", "cpu.usage");
    const cpu = within(rowFor("cpu.usage"));
    expect(cpu.getByText("0 labels")).toBeTruthy();
    expect(cpu.getAllByText("-").length).toBeGreaterThanOrEqual(4);
    expect(rowFor("memory.used")).toBeTruthy();
    expect(screen.queryByText("Metrics are not listed")).toBeNull();
    expect(stat("Total Metrics")).toBe("2");
    expect(stat("Counters")).toBe("-");
    expect(stat("Gauges")).toBe("-");
    expect(stat("Histograms")).toBe("-");
  });

  it("keeps a queried metric's data-point count when the metric is then aggregated", async () => {
    ts.query.mockResolvedValue(ok({
      dataPoints: Array.from({ length: 12 }, (_, i) => ({ timestamp: 1_700_000_000_000 + i, value: i })),
    }));
    render(<TimeSeriesPage />);
    await openQueryDialog("cpu.usage");
    const aggregation = screen.getAllByRole("combobox")[0] as HTMLSelectElement;
    // No aggregation picked: the page runs a raw query.
    fireEvent.change(aggregation, { target: { value: "" } });
    fireEvent.click(screen.getByRole("button", { name: "Run Query" }));
    await waitFor(() => expect(toast).toHaveBeenCalledWith(expect.objectContaining({ title: "Query completed", description: "12 data points returned" })));
    await waitFor(() => expect(within(rowFor("cpu.usage")).getByTestId("data-point-count").textContent).toBe("12"));
    fireEvent.change(aggregation, { target: { value: "AVG" } });
    fireEvent.click(screen.getByRole("button", { name: "Run Query" }));
    await waitFor(() => expect(ts.aggregate).toHaveBeenCalled());
    await waitFor(() => expect(toast).toHaveBeenCalledWith(expect.objectContaining({ title: "Aggregation completed" })));
    expect(ts.query).toHaveBeenCalledTimes(1);
    expect(within(rowFor("cpu.usage")).getByTestId("data-point-count").textContent).toBe("12");
  });

  it("refuses to query without a metric name", async () => {
    render(<TimeSeriesPage />);
    fireEvent.click(screen.getByRole("button", { name: /Query Data/ }));
    fireEvent.change(await screen.findByLabelText("Metric Name"), { target: { value: " " } });
    fireEvent.click(screen.getByRole("button", { name: "Run Query" }));
    await waitFor(() =>
      expect(toast).toHaveBeenCalledWith(expect.objectContaining({ description: "Metric name is required" })),
    );
    expect(ts.aggregate).not.toHaveBeenCalled();
    expect(ts.query).not.toHaveBeenCalled();
  });

  it("aggregates the metric of the row over the range, by hourly average by default", async () => {
    render(<TimeSeriesPage />);
    await queryMetrics("cpu.usage");
    ts.aggregate.mockClear();
    const metric = await openQueryFor("cpu.usage");
    expect(metric.value).toBe("cpu.usage");
    fireEvent.change(screen.getByLabelText("Start Time"), { target: { value: "2026-11-01T00:00" } });
    fireEvent.change(screen.getByLabelText("End Time"), { target: { value: "2026-11-02T00:00" } });
    fireEvent.click(screen.getByRole("button", { name: "Run Query" }));
    await waitFor(() =>
      expect(ts.aggregate).toHaveBeenCalledWith({
        metric: "cpu.usage",
        startTime: new Date("2026-11-01T00:00").getTime(),
        endTime: new Date("2026-11-02T00:00").getTime(),
        bucket: "HOUR",
        aggregations: [{ function: "AVG" }],
      }),
    );
    expect(ts.query).not.toHaveBeenCalled();
    expect(toast).toHaveBeenCalledWith(expect.objectContaining({ title: "Aggregation completed", description: "12 buckets returned" }));
  });

  it("shows the first ten buckets, a null value and how many more there are", async () => {
    render(<TimeSeriesPage />);
    await openQueryDialog("memory.used");
    fireEvent.click(screen.getByRole("button", { name: "Run Query" }));
    expect(await screen.findByText("12 buckets, 5ms execution time")).toBeTruthy();
    expect(screen.getByText("null")).toBeTruthy();
    expect(screen.getByText("9.50")).toBeTruthy();
    expect(screen.queryByText("10.50")).toBeNull();
    expect(screen.getByText("... and 2 more")).toBeTruthy();
  });

  it("uses the aggregation and bucket the operator picks", async () => {
    render(<TimeSeriesPage />);
    fireEvent.click(screen.getByRole("button", { name: /Query Data/ }));
    fireEvent.change(await screen.findByLabelText("Metric Name"), { target: { value: "requests.total" } });
    fireEvent.change(screen.getByDisplayValue("Average"), { target: { value: "SUM" } });
    fireEvent.change(screen.getByDisplayValue("Hour"), { target: { value: "DAY" } });
    fireEvent.click(screen.getByRole("button", { name: "Run Query" }));
    await waitFor(() =>
      expect(ts.aggregate).toHaveBeenCalledWith(
        expect.objectContaining({ metric: "requests.total", bucket: "DAY", aggregations: [{ function: "SUM" }] }),
      ),
    );
  });

  it("reports no buckets when the aggregation returns none", async () => {
    ts.aggregate.mockResolvedValue(ok({ executionTimeMs: 1 }));
    render(<TimeSeriesPage />);
    await openQueryDialog("cpu.usage");
    fireEvent.click(screen.getByRole("button", { name: "Run Query" }));
    await waitFor(() => expect(toast).toHaveBeenCalledWith(expect.objectContaining({ description: "0 buckets returned" })));
    expect(screen.queryByText("Aggregation Result")).toBeNull();
  });

  it("reports a refused aggregation", async () => {
    ts.aggregate.mockResolvedValue(refused("unknown metric"));
    render(<TimeSeriesPage />);
    await openQueryDialog("cpu.usage");
    fireEvent.click(screen.getByRole("button", { name: "Run Query" }));
    await waitFor(() =>
      expect(toast).toHaveBeenCalledWith(expect.objectContaining({ title: "Aggregation failed", description: "unknown metric" })),
    );
    expect(screen.queryByText("Aggregation Result")).toBeNull();
    // A refused metric is not listed.
    expect(screen.queryByText("cpu.usage")).toBeNull();
    expect(screen.getByText("Metrics are not listed")).toBeTruthy();
  });

  it("deletes all of a metric's data only after confirmation", async () => {
    vi.stubGlobal("confirm", vi.fn().mockReturnValueOnce(false).mockReturnValue(true));
    render(<TimeSeriesPage />);
    await queryMetrics("cpu.usage", "request.latency");
    const del = () => within(rowFor("request.latency")).getByRole("menuitem", { name: /Delete Data/ });
    fireEvent.click(del());
    expect(ts.deleteRange).not.toHaveBeenCalled();
    const before = Date.now();
    fireEvent.click(del());
    await waitFor(() => expect(ts.deleteRange).toHaveBeenCalledTimes(1));
    const call = ts.deleteRange.mock.calls[0][0] as { metric: string; startTime: number; endTime: number };
    expect(call.metric).toBe("request.latency");
    expect(call.startTime).toBe(0);
    expect(call.endTime).toBeGreaterThanOrEqual(before);
    await waitFor(() => expect(toast).toHaveBeenCalledWith(expect.objectContaining({ title: "Data deleted", description: "7 data points deleted" })));
  });

  it("reports zero deleted points when the count is absent, and a refused delete", async () => {
    vi.stubGlobal("confirm", vi.fn(() => true));
    ts.deleteRange.mockResolvedValueOnce(ok({})).mockResolvedValueOnce(refused("retention lock"));
    render(<TimeSeriesPage />);
    await queryMetrics("cpu.usage", "request.latency");
    fireEvent.click(within(rowFor("cpu.usage")).getByRole("menuitem", { name: /Delete Data/ }));
    await waitFor(() => expect(toast).toHaveBeenCalledWith(expect.objectContaining({ description: "0 data points deleted" })));
    fireEvent.click(within(rowFor("cpu.usage")).getByRole("menuitem", { name: /Delete Data/ }));
    await waitFor(() =>
      expect(toast).toHaveBeenCalledWith(expect.objectContaining({ title: "Delete failed", description: "retention lock" })),
    );
  });

  it("offers no Create Metric dialog and no Coming Soon toast", async () => {
    render(<TimeSeriesPage />);
    await screen.findByText("Metrics are not listed");
    expect(screen.queryByRole("button", { name: /Create Metric/ })).toBeNull();
    expect(screen.queryByRole("button", { name: /Learn how to create metrics/ })).toBeNull();
    expect(screen.queryByText("Coming Soon")).toBeNull();
    expect(toast).not.toHaveBeenCalled();
  });

  it("deletes nothing when the bulk delete is not confirmed", async () => {
    const confirm = vi.fn(() => false);
    vi.stubGlobal("confirm", confirm);
    render(<TimeSeriesPage />);
    await queryMetrics("cpu.usage", "request.latency");
    selectRows("cpu.usage", "request.latency");
    fireEvent.click(screen.getByRole("button", { name: "Delete selected data (2)" }));
    expect(confirm).toHaveBeenCalledWith(expect.stringContaining("Delete all data for 2 selected metrics?"));
    expect(ts.deleteRange).not.toHaveBeenCalled();
  });

  it("goes on with the next selected metric after a refused bulk delete", async () => {
    const unhandled = vi.fn();
    process.on("unhandledRejection", unhandled);
    try {
      vi.stubGlobal("confirm", vi.fn(() => true));
      ts.deleteRange.mockResolvedValueOnce(refused("retention lock")).mockResolvedValueOnce(ok({ deletedCount: 3 }));
      render(<TimeSeriesPage />);
      await queryMetrics("cpu.usage", "request.latency");
      selectRows("cpu.usage", "request.latency");
      fireEvent.click(screen.getByRole("button", { name: "Delete selected data (2)" }));
      await waitFor(() => expect(ts.deleteRange).toHaveBeenCalledTimes(2));
      const metrics = ts.deleteRange.mock.calls.map((c) => (c[0] as { metric: string }).metric);
      expect(metrics).toEqual(["cpu.usage", "request.latency"]);
      await waitFor(() =>
        expect(toast).toHaveBeenCalledWith(expect.objectContaining({ title: "Delete failed", description: "retention lock" })),
      );
      await waitFor(() =>
        expect(toast).toHaveBeenCalledWith(expect.objectContaining({ title: "Data deleted", description: "3 data points deleted" })),
      );
      await new Promise((resolve) => setTimeout(resolve, 0));
      expect(unhandled).not.toHaveBeenCalled();
    } finally {
      process.off("unhandledRejection", unhandled);
    }
  });
});
