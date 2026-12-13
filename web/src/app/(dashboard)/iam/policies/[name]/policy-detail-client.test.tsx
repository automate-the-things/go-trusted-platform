import * as React from "react";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import PolicyDetailClient from "./policy-detail-client";

// QuicBaaSIAMAdapter.UpdatePolicy answers 400 to any non-empty spec_yaml, so
// the detail page saves a policy's description, priority and labels only (#1965).
const iam = {
  getPolicy: vi.fn(),
  deletePolicy: vi.fn(async () => ({ success: true, data: {} })),
  updatePolicy: vi.fn(async (_req: Record<string, unknown>) => ({ success: true, data: {} })),
  validatePolicy: vi.fn(
    async (_req: Record<string, unknown>): Promise<Record<string, unknown>> => ({ success: true, data: { valid: true } }),
  ),
  testPolicy: vi.fn(async (_req: Record<string, unknown>) => ({ success: true, data: { allowed: true } })),
};

describe("PolicyDetailClient test card", () => {
  it("sends the page's policy name with the case and shows the decision", async () => {
    render(<PolicyDetailClient />);
    fireEvent.change(screen.getByLabelText("Subject"), { target: { value: "alice" } });
    fireEvent.change(screen.getByLabelText("Action"), { target: { value: "read" } });
    fireEvent.change(screen.getByLabelText("Resource"), { target: { value: "doc/1" } });
    fireEvent.click(screen.getByRole("button", { name: "Run test" }));

    await waitFor(() => expect(iam.testPolicy).toHaveBeenCalledTimes(1));
    expect(iam.testPolicy.mock.calls[0]?.[0]).toEqual({
      tenantId: "t1", policyName: "p1", subjectId: "alice", action: "read", resource: "doc/1", roles: [], groups: [],
    });
    expect(await screen.findByText("Allowed")).toBeTruthy();
  });
});
const toastResult = { toast: vi.fn() };
const routerResult = { push: vi.fn() };
const authResult = { tenantId: "t1", isLoading: false };
const apiResult = {
  data: {
    policy: {
      description: "old desc",
      priority: 3,
      labels: { team: "ops" },
      spec_yaml: "spec:\n  rules: []\n",
    },
  },
  isLoading: false,
  error: null,
  refetch: vi.fn(),
};
const mutationResult = { mutate: vi.fn(), isLoading: false };
const nav: { params: Record<string, string>; pathname: string } = {
  params: { name: "p1" },
  pathname: "/iam/policies/p1",
};

vi.mock("next/navigation", () => ({
  useRouter: () => routerResult,
  useParams: () => nav.params,
  usePathname: () => nav.pathname,
}));

vi.mock("@/contexts/AuthContext", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/contexts/AuthContext")>()),
  useAuth: () => authResult,
}));

vi.mock("@/hooks", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/hooks")>()),
  useIAM: () => iam,
  useApi: () => apiResult,
  useMutation: () => mutationResult,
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
  disabledOps.clear();
  nav.params = { name: "p1" };
  nav.pathname = "/iam/policies/p1";
});

describe("PolicyDetailClient view", () => {
  // The real server serves the static export's placeholder page for every
  // /iam/policies/<name>: the route param is the build-time placeholder and
  // the name comes from the URL. The real-server E2E waits for the name as
  // exact page text, so it must be an element of its own.
  it("shows the policy name from the URL and its description", () => {
    nav.params = { name: "__placeholder__" };
    nav.pathname = "/iam/policies/e2e-policy-abc";
    render(<PolicyDetailClient />);
    // Playwright's exact getByText compares an element's whole text, children
    // included; testing-library's matches its own text nodes only.
    const name = screen.getByText("e2e-policy-abc", { exact: true });
    expect(name.textContent).toBe("e2e-policy-abc");
    expect(screen.getByText("old desc").textContent).toBe("old desc");
    expect(screen.getByTestId("policy-labels").textContent).toBe("team=ops");
  });

  // resolveDynamicId already decodes the URL segment; a second decode throws
  // on a bare "%" and turns an encoded "%2F" in the name into "/".
  it.each([
    ["/iam/policies/100%25-off", "100%-off"],
    ["/iam/policies/a%252Fb", "a%2Fb"],
  ])("decodes the policy name in %s once", async (pathname, policyName) => {
    nav.params = { name: "__placeholder__" };
    nav.pathname = pathname;
    render(<PolicyDetailClient />);
    expect(screen.getByText(policyName, { exact: true }).textContent).toBe(policyName);

    fireEvent.change(screen.getByLabelText("Subject"), { target: { value: "alice" } });
    fireEvent.change(screen.getByLabelText("Action"), { target: { value: "read" } });
    fireEvent.change(screen.getByLabelText("Resource"), { target: { value: "doc/1" } });
    fireEvent.click(screen.getByRole("button", { name: "Run test" }));
    await waitFor(() => expect(iam.testPolicy).toHaveBeenCalledTimes(1));
    expect(iam.testPolicy.mock.calls[0]?.[0]).toMatchObject({ policyName });
  });
});

describe("PolicyDetailClient edit", () => {
  it("saves a description-only change with no spec_yaml in the update", async () => {
    render(<PolicyDetailClient />);
    fireEvent.click(screen.getByRole("button", { name: "Edit" }));
    fireEvent.change(screen.getByLabelText("Description"), { target: { value: "new desc" } });
    const save = screen.getByRole("button", { name: "Save" }) as HTMLButtonElement;
    expect(save.disabled).toBe(false);
    fireEvent.click(save);

    await waitFor(() => expect(iam.updatePolicy).toHaveBeenCalledTimes(1));
    const req = iam.updatePolicy.mock.calls[0][0];
    // Only the changed field goes: the stored priority and labels are left to
    // the server, so another administrator's change to them is not reversed.
    expect(req).toEqual({ tenantId: "t1", policyName: "p1", description: "new desc" });
    expect(req).not.toHaveProperty("spec_yaml");
    expect(req).not.toHaveProperty("specYaml");
    expect(req).not.toHaveProperty("spec");
  });
});

describe("PolicyDetailClient edit gate", () => {
  const updateOp = "PUT /api/v1/iam/tenants/{tenant}/policies/{id}";

  it("disables Edit with the server's reason when updates are disabled", () => {
    disabledOps.set(updateOp, "policy updates are not served by this backend");
    render(<PolicyDetailClient />);
    const edit = screen.getByRole("button", { name: "Edit" }) as HTMLButtonElement;
    expect(edit.disabled).toBe(true);
    expect(edit.getAttribute("title")).toBe("policy updates are not served by this backend");
    expect(edit.getAttribute("data-capability-op")).toBe(updateOp);

    fireEvent.click(edit);
    expect(screen.queryByLabelText("Description")).toBeNull();
    expect(screen.queryByRole("button", { name: "Save" })).toBeNull();
  });

  it("opens the editor when updates are enabled", () => {
    render(<PolicyDetailClient />);
    const edit = screen.getByRole("button", { name: "Edit" }) as HTMLButtonElement;
    expect(edit.disabled).toBe(false);
    expect(edit.getAttribute("data-capability-op")).toBe(updateOp);
    fireEvent.click(edit);
    expect(screen.getByLabelText("Description")).toBeTruthy();
  });
});

describe("PolicyDetailClient validate", () => {
  const validateButton = () => screen.getByRole("button", { name: "Validate" }) as HTMLButtonElement;

  // The app rename form's gate (#2054): a 501, or the structured 503 for a
  // backend that is not configured, holds Validate off with the server's reason.
  it.each([
    [{ code: "UNIMPLEMENTED", message: "policy validation not supported", status: 501 }, "HTTP 501"],
    [
      {
        code: "SERVICE_UNAVAILABLE",
        message: "iam not configured",
        status: 503,
        details: { reason: "SERVICE_NOT_CONFIGURED" },
      },
      "HTTP 503",
    ],
  ])("disables Validate with the server's reason after %o", async (error, status) => {
    iam.validatePolicy.mockResolvedValueOnce({ success: false, error });
    render(<PolicyDetailClient />);
    fireEvent.click(validateButton());

    const reason = await screen.findByTestId("policy-validate-unavailable");
    expect(reason.textContent).toBe(`${error.message} (${status})`);
    expect(validateButton().disabled).toBe(true);
    expect(validateButton().title).toBe(`${error.message} (${status})`);
    expect(screen.queryByText(/Empty validation response/)).toBeNull();
    fireEvent.click(validateButton());
    expect(iam.validatePolicy).toHaveBeenCalledTimes(1);
  });

  it("shows the SDK error reason of any other failure and keeps Validate on", async () => {
    iam.validatePolicy.mockResolvedValueOnce({
      success: false,
      error: { code: "SERVICE_UNAVAILABLE", message: "iam backend restarting", status: 503 },
    });
    render(<PolicyDetailClient />);
    fireEvent.click(validateButton());

    expect(await screen.findByText("Validation failed: iam backend restarting")).toBeTruthy();
    expect(screen.queryByText(/Empty validation response/)).toBeNull();
    expect(screen.queryByTestId("policy-validate-unavailable")).toBeNull();
    await waitFor(() => expect(validateButton().disabled).toBe(false));
  });
});
