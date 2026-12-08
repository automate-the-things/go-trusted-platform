import * as React from "react";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

// #2071: the import dialog hands the chosen archive to the SDK's
// VTPMService.importBundle (network boundary, mocked here) and never calls
// fetch itself.

const { vtpm, toast } = vi.hoisted(() => ({
  vtpm: { importBundle: vi.fn() },
  toast: vi.fn(),
}));

vi.mock("@/hooks", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/hooks")>()),
  useVTPM: () => vtpm,
  useToast: () => ({ toast }),
}));

vi.mock("@/hooks/use-toast", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/hooks/use-toast")>()),
  useToast: () => ({ toast }),
}));

import { VTPMImportDialog } from "./vtpm-import-dialog";

const bundle = { id: "b-imported", manifest: { hostname: "vm-imported" } };

function archive(): File {
  return new File([new Uint8Array([0x1f, 0x8b, 0x08, 0x00])], "b-imported.tar.gz", { type: "application/gzip" });
}

async function openDialog(onImported = vi.fn()) {
  render(<VTPMImportDialog onImported={onImported} />);
  fireEvent.click(screen.getByTestId("vtpm-import-trigger"));
  await screen.findByTestId("vtpm-import-file");
  return onImported;
}

function choose(file: File) {
  fireEvent.change(screen.getByTestId("vtpm-import-file"), { target: { files: [file] } });
}

const fetchSpy = vi.fn();

beforeEach(() => {
  vtpm.importBundle.mockReset();
  toast.mockReset();
  fetchSpy.mockReset();
  vi.stubGlobal("fetch", fetchSpy);
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("VTPMImportDialog", () => {
  it("submit is disabled until a file is chosen", async () => {
    await openDialog();
    const submit = screen.getByTestId("vtpm-import-submit") as HTMLButtonElement;
    expect(submit.disabled).toBe(true);
    expect(screen.getByTestId("vtpm-import-file").getAttribute("accept")).toBe(".tar.gz,.tgz,application/gzip");
    choose(archive());
    expect(submit.disabled).toBe(false);
  });

  it("imports the chosen file through the SDK and calls onImported", async () => {
    vtpm.importBundle.mockResolvedValue({ bundle });
    const onImported = await openDialog();
    const file = archive();
    choose(file);
    fireEvent.click(screen.getByTestId("vtpm-import-submit"));

    await waitFor(() => expect(onImported).toHaveBeenCalledWith(bundle));
    expect(vtpm.importBundle).toHaveBeenCalledTimes(1);
    expect(vtpm.importBundle).toHaveBeenCalledWith(file);
    expect(screen.queryByTestId("vtpm-import-error")).toBeNull();
  });

  // The REST handler answers with the flat BundleResponse ({id, mode, ...}),
  // not the SDK's declared {bundle} (#445): onImported still gets the ID, so
  // the page refetches the list.
  it("calls onImported with the ID of the flat REST bundle payload", async () => {
    vtpm.importBundle.mockResolvedValue({ id: "b-flat", mode: "pre-assigned", hostname: "vm-flat" });
    const onImported = await openDialog();
    choose(archive());
    fireEvent.click(screen.getByTestId("vtpm-import-submit"));

    await waitFor(() => expect(onImported).toHaveBeenCalledWith(expect.objectContaining({ id: "b-flat" })));
    expect(screen.queryByTestId("vtpm-import-error")).toBeNull();
  });

  it("shows the server's message when the import is refused", async () => {
    vtpm.importBundle.mockRejectedValue(
      Object.assign(new Error("vtpm: bundle b-imported already exists"), { status: 409 }),
    );
    const onImported = await openDialog();
    choose(archive());
    fireEvent.click(screen.getByTestId("vtpm-import-submit"));

    const error = await screen.findByTestId("vtpm-import-error");
    expect(error.textContent).toContain("vtpm: bundle b-imported already exists");
    expect(onImported).not.toHaveBeenCalled();
    expect((screen.getByTestId("vtpm-import-submit") as HTMLButtonElement).disabled).toBe(false);
  });

  it("never calls global fetch outside the SDK client", async () => {
    vtpm.importBundle.mockResolvedValue({ bundle });
    const onImported = await openDialog();
    choose(archive());
    fireEvent.click(screen.getByTestId("vtpm-import-submit"));

    await waitFor(() => expect(onImported).toHaveBeenCalled());
    expect(fetchSpy).not.toHaveBeenCalled();
  });
});
