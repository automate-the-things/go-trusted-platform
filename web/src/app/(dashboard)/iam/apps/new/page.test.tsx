import * as React from "react";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import NewAppPage from "./page";

const { push } = vi.hoisted(() => ({ push: vi.fn() }));
const registerApp = vi.fn();
const iam = { registerApp };
const toast = vi.fn();
const toastResult = { toast };
const router = { push };
const auth = { tenantId: "t1", isLoading: false };

vi.mock("next/navigation", () => ({
  useRouter: () => router,
}));

vi.mock("@/hooks", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/hooks")>()),
  useIAM: () => iam,
  useToast: () => toastResult,
}));

vi.mock("@/contexts/AuthContext", () => ({
  useAuth: () => auth,
}));

// Register Application sits behind main's capability gate (#2033); offer it here.
vi.mock("@/hooks/use-capabilities", () => ({
  useCapabilities: () => ({
    loading: false,
    error: undefined,
    capability: () => ({ enabled: true }),
  }),
}));

function register() {
  fireEvent.change(screen.getByLabelText("Application Name *"), { target: { value: "App" } });
  fireEvent.click(screen.getByRole("button", { name: "Register Application" }));
}

describe("NewAppPage", () => {
  beforeEach(() => {
    push.mockReset();
    registerApp.mockReset();
    toast.mockReset();
  });

  afterEach(() => {
    cleanup();
  });

  // Console app credential handling (the one-time secret screen, Rotate
  // Secret, rename) is outside #1958 (Codex on #1965) and goes to its own
  // review: the register page keeps main's behaviour and routes back to the
  // list on success.
  it("routes back to the applications list once registered", async () => {
    registerApp.mockResolvedValue({ data: { client_id: "c-1", client_secret: "s3cret", name: "App" } });
    render(<NewAppPage />);

    register();

    await vi.waitFor(() => expect(push).toHaveBeenCalledWith("/iam/apps"));
    expect(screen.queryByText("s3cret")).toBeNull();
  });
});
