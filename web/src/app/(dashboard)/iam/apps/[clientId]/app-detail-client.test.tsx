import * as React from "react";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import AppDetailClient from "./app-detail-client";

// The real-server E2E (iam-policies-apps.spec.ts) renames an app on
// /iam/apps/<clientId> and waits for the new name as page text. The page
// must show the name UpdateApp returned, even when a later GetApp read
// still answers the old name.
const iam = {
  getApp: vi.fn(async () => ({
    success: true,
    data: { app: { client_id: "app-1", name: "old-name" } },
  })),
  updateApp: vi.fn(async () => ({
    success: true,
    data: { app: { client_id: "app-1", name: "new-name" }, timestamp: "" },
  })),
  deleteApp: vi.fn(async () => ({ success: true, data: {} })),
  rotateAppSecret: vi.fn(async (_tenantId: string, _clientId: string) => ({
    success: true,
    data: { clientId: "app-1", name: "old-name", clientSecret: "rotated-1", timestamp: "" } as {
      clientId?: string;
      name?: string;
      clientSecret?: string;
      timestamp?: string;
    },
  })),
};
const routerResult = { push: vi.fn() };
const authResult = { tenantId: "t1" };
const toastResult = { toast: vi.fn() };

vi.mock("next/navigation", () => ({
  useRouter: () => routerResult,
  useParams: () => ({ clientId: "app-1" }),
  usePathname: () => "/iam/apps/app-1",
}));

vi.mock("@/contexts/AuthContext", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/contexts/AuthContext")>()),
  useAuth: () => authResult,
}));

vi.mock("@/hooks", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/hooks")>()),
  useIAM: () => iam,
  useToast: () => toastResult,
}));

// Operations the server reports disabled, with the reason it gives.
const disabledOps = new Map<string, string>();

vi.mock("@/hooks/use-capabilities", () => ({
  useCapabilities: () => ({
    loading: false,
    error: undefined,
    capability: (op: string) =>
      disabledOps.has(op) ? { enabled: false, reason: disabledOps.get(op) } : { enabled: true },
  }),
}));

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
  vi.restoreAllMocks();
  disabledOps.clear();
});

// Rotation lives on the detail page as well as the list: an app beyond the
// list's first server page is reached by its client ID (#2054).
describe("AppDetailClient Rotate Secret", () => {
  const ROTATE_OP = "POST /api/v1/iam/tenants/{tenant}/apps/{id}/rotate";
  const rotateButton = () => screen.getByRole("button", { name: "Rotate Secret" }) as HTMLButtonElement;

  it("rotates the page's app by its client ID and shows the new secret once", async () => {
    vi.spyOn(window, "confirm").mockReturnValue(true);
    render(<AppDetailClient />);
    await screen.findByText("old-name");
    expect(rotateButton().getAttribute("data-capability-op")).toBe(ROTATE_OP);
    fireEvent.click(rotateButton());

    await waitFor(() => expect(iam.rotateAppSecret).toHaveBeenCalledWith("t1", "app-1"));
    const shown = await screen.findByTestId("app-rotated-secret");
    expect(shown.textContent).toContain("rotated-1");
    fireEvent.click(screen.getByRole("button", { name: "Dismiss" }));
    expect(screen.queryByTestId("app-rotated-secret")).toBeNull();
  });

  it("does not rotate when the confirm is declined", async () => {
    vi.spyOn(window, "confirm").mockReturnValue(false);
    render(<AppDetailClient />);
    await screen.findByText("old-name");
    fireEvent.click(rotateButton());
    expect(iam.rotateAppSecret).not.toHaveBeenCalled();
  });

  it("disables Rotate Secret with the server's reason when the op is off", async () => {
    disabledOps.set(ROTATE_OP, "rotation is not served by this backend");
    const confirm = vi.spyOn(window, "confirm").mockReturnValue(true);
    render(<AppDetailClient />);
    await screen.findByText("old-name");
    expect(rotateButton().disabled).toBe(true);
    expect(rotateButton().getAttribute("title")).toBe("rotation is not served by this backend");
    fireEvent.click(rotateButton());
    expect(confirm).not.toHaveBeenCalled();
    expect(iam.rotateAppSecret).not.toHaveBeenCalled();
  });

  it("shows no secret and reports the loss when the server returns none", async () => {
    vi.spyOn(window, "confirm").mockReturnValue(true);
    iam.rotateAppSecret.mockResolvedValueOnce({ success: true, data: { clientId: "app-1" } });
    render(<AppDetailClient />);
    await screen.findByText("old-name");
    fireEvent.click(rotateButton());
    await waitFor(() =>
      expect(toastResult.toast).toHaveBeenCalledWith(
        expect.objectContaining({ title: "Secret rotated, but no new secret was returned" }),
      ),
    );
    expect(screen.queryByTestId("app-rotated-secret")).toBeNull();
  });

  it("clears the first secret when a confirmed second rotation fails", async () => {
    vi.spyOn(window, "confirm").mockReturnValue(true);
    render(<AppDetailClient />);
    await screen.findByText("old-name");
    fireEvent.click(rotateButton());
    expect((await screen.findByTestId("app-rotated-secret")).textContent).toContain("rotated-1");

    // The server may have committed the second rotation before its answer
    // was lost: the first secret no longer works and must not stay shown.
    iam.rotateAppSecret.mockRejectedValueOnce(new Error("connection reset"));
    await waitFor(() => expect(rotateButton().disabled).toBe(false));
    fireEvent.click(rotateButton());
    await waitFor(() =>
      expect(toastResult.toast).toHaveBeenCalledWith(
        expect.objectContaining({ title: "Error rotating secret" }),
      ),
    );
    expect(screen.queryByTestId("app-rotated-secret")).toBeNull();
    expect(screen.queryByText("rotated-1")).toBeNull();
  });
});

// The row plan (#2054 slice 4) shows response types and resource prefix
// beside the grant types and redirect URIs.
describe("AppDetailClient fields", () => {
  it("shows the response types and resource prefix GetApp returned", async () => {
    iam.getApp.mockResolvedValueOnce({
      success: true,
      data: {
        app: {
          client_id: "app-1",
          name: "old-name",
          response_types: ["code", "id_token"],
          resource_prefix: "console/",
        },
      },
    } as Awaited<ReturnType<typeof iam.getApp>>);
    render(<AppDetailClient />);
    await screen.findByText("old-name");
    expect(screen.getByText("Response Types")).toBeTruthy();
    expect(screen.getByText("code")).toBeTruthy();
    expect(screen.getByText("id_token")).toBeTruthy();
    expect(screen.getByTestId("app-resource-prefix").textContent).toBe("console/");
  });
});

describe("AppDetailClient Save", () => {
  it("shows the name UpdateApp returned after Save", async () => {
    render(<AppDetailClient />);
    await screen.findByText("old-name");

    fireEvent.change(screen.getByLabelText("Application name"), {
      target: { value: "new-name" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));

    await waitFor(() =>
      expect(iam.updateApp).toHaveBeenCalledWith({
        tenantId: "t1",
        clientId: "app-1",
        name: "new-name",
      }),
    );
    expect(await screen.findByText("new-name")).toBeTruthy();
    await waitFor(() => expect(screen.queryByText("old-name")).toBeNull());
  });

  // PUT /apps/{clientId} treats absent redirect URIs and grant types as
  // unchanged, so a rename sends the name alone.
  it("sends a name-only PUT and leaves redirect URIs and grant types out", async () => {
    iam.getApp.mockResolvedValueOnce({
      success: true,
      data: {
        app: {
          client_id: "app-1",
          name: "old-name",
          redirect_uris: ["https://example.com/callback"],
          grant_types: ["client_credentials"],
        },
      },
    } as Awaited<ReturnType<typeof iam.getApp>>);
    render(<AppDetailClient />);
    await screen.findByText("old-name");

    fireEvent.change(screen.getByLabelText("Application name"), {
      target: { value: "new-name" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));

    await waitFor(() =>
      expect(iam.updateApp).toHaveBeenCalledWith({
        tenantId: "t1",
        clientId: "app-1",
        name: "new-name",
      }),
    );
    const calls = iam.updateApp.mock.calls as unknown as Array<[Record<string, unknown>]>;
    const sent = calls[0]?.[0];
    expect(sent).not.toHaveProperty("redirectUris");
    expect(sent).not.toHaveProperty("grantTypes");
    const shown = await screen.findByText("new-name");
    expect(shown.textContent).toBe("new-name");
  });

  // A reply that carries the record is the server's word on every field:
  // the page drops the redirect URIs and grant types GetApp read, even when
  // the reply's lists are empty.
  it("shows the record UpdateApp returned, not the fields GetApp read", async () => {
    iam.getApp.mockResolvedValueOnce({
      success: true,
      data: {
        app: {
          client_id: "app-1",
          name: "old-name",
          redirect_uris: ["https://old.example.com/callback"],
          grant_types: ["client_credentials"],
          response_types: ["token"],
          resource_prefix: "old/",
        },
      },
    } as Awaited<ReturnType<typeof iam.getApp>>);
    iam.updateApp.mockResolvedValueOnce({
      success: true,
      data: {
        app: {
          clientId: "app-1",
          name: "new-name",
          redirectUris: [],
          grantTypes: ["authorization_code"],
          responseTypes: ["code"],
          resourcePrefix: "console/",
        },
        timestamp: "",
      },
    } as unknown as Awaited<ReturnType<typeof iam.updateApp>>);
    render(<AppDetailClient />);
    await screen.findByText("old-name");
    expect(screen.getByText("https://old.example.com/callback")).toBeTruthy();

    fireEvent.change(screen.getByLabelText("Application name"), {
      target: { value: "new-name" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));

    expect(await screen.findByText("new-name")).toBeTruthy();
    await waitFor(() => expect(screen.queryByText("https://old.example.com/callback")).toBeNull());
    expect(screen.queryByText("client_credentials")).toBeNull();
    expect(screen.getByText("authorization_code")).toBeTruthy();
    expect(screen.getByTestId("app-response-types").textContent).toBe("code");
    expect(screen.getByTestId("app-resource-prefix").textContent).toBe("console/");
  });

  // The server may answer the PUT with an empty body: the rename still
  // succeeded, so the page shows the submitted name, not the old one.
  it("shows the submitted name when UpdateApp answers with no body", async () => {
    iam.updateApp.mockResolvedValueOnce({
      success: true,
    } as unknown as Awaited<ReturnType<typeof iam.updateApp>>);
    render(<AppDetailClient />);
    await screen.findByText("old-name");

    fireEvent.change(screen.getByLabelText("Application name"), {
      target: { value: "new-name" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));

    expect(await screen.findByText("new-name")).toBeTruthy();
    await waitFor(() => expect(screen.queryByText("old-name")).toBeNull());
    expect(toastResult.toast).toHaveBeenCalledWith(
      expect.objectContaining({ title: "Application updated" }),
    );
  });

  // The real-server E2E requires UpdateApp to persist; a server that refuses
  // the operation is covered here: the page shows the refusal and keeps the
  // old name.
  it("shows the refusal and keeps the old name when UpdateApp is refused", async () => {
    iam.updateApp.mockResolvedValueOnce({
      success: false,
      error: { code: "UNIMPLEMENTED", message: "app update not supported", status: 501 },
    } as unknown as Awaited<ReturnType<typeof iam.updateApp>>);
    render(<AppDetailClient />);
    await screen.findByText("old-name");

    fireEvent.change(screen.getByLabelText("Application name"), {
      target: { value: "new-name" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));

    await waitFor(() =>
      expect(toastResult.toast).toHaveBeenCalledWith(
        expect.objectContaining({
          title: "Failed to update application",
          variant: "destructive",
        }),
      ),
    );
    expect(toastResult.toast).not.toHaveBeenCalledWith(
      expect.objectContaining({ title: "Application updated" }),
    );
    expect(screen.getByText("old-name")).toBeTruthy();
  });

  // A 501 means the backend cannot rename apps here: Save is held off with
  // the server's reason, the toast carries the server's message, and a
  // second submit sends nothing.
  it("disables Save with the server's reason after a 501 and sends no second PUT", async () => {
    iam.updateApp.mockResolvedValueOnce({
      success: false,
      error: { code: "UNIMPLEMENTED", message: "app update not supported", status: 501 },
    } as unknown as Awaited<ReturnType<typeof iam.updateApp>>);
    render(<AppDetailClient />);
    await screen.findByText("old-name");

    fireEvent.change(screen.getByLabelText("Application name"), {
      target: { value: "new-name" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));

    await waitFor(() =>
      expect(toastResult.toast).toHaveBeenCalledWith(
        expect.objectContaining({
          title: "Failed to update application",
          description: "app update not supported",
        }),
      ),
    );
    const save = await screen.findByRole("button", { name: "Save" });
    await waitFor(() => expect(save.getAttribute("data-integration-gap")).toBe("true"));
    expect((save as HTMLButtonElement).disabled).toBe(true);
    expect(screen.getByTestId("app-rename-unavailable").textContent).toContain("app update not supported");

    fireEvent.click(save);
    const form = save.closest("form");
    if (form) fireEvent.submit(form);
    expect(iam.updateApp).toHaveBeenCalledTimes(1);
  });
});
