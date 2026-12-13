import * as React from "react";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import NewPolicyPage from "./page";

const iam = {
  createPolicy: vi.fn(async () => ({ success: true, data: {} })),
  validatePolicy: vi.fn(async () => ({ success: true, data: { valid: true, errors: [] as string[] } })),
};
const toastResult = { toast: vi.fn() };
const routerResult = { push: vi.fn() };
const authResult = { tenantId: "t1", isLoading: false };

vi.mock("next/navigation", () => ({
  useRouter: () => routerResult,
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

const { off } = vi.hoisted(() => ({ off: new Set<string>() }));

vi.mock("@/hooks/use-capabilities", () => ({
  useCapabilities: () => ({
    loading: false,
    error: undefined,
    capability: (op: string) =>
      off.has(op) ? { enabled: false, reason: "not-configured: iam" } : { enabled: true },
  }),
}));

const CREATE_POLICY_OP = "POST /api/v1/iam/tenants/{tenant}/policies";
const VALIDATE_POLICY_OP = "POST /api/v1/iam/tenants/{tenant}/policies/validate";

function fillForm() {
  fireEvent.change(screen.getByLabelText("Name *"), { target: { value: "allow-read" } });
  fireEvent.change(screen.getByLabelText("Description"), { target: { value: "Allow: reads" } });
  fireEvent.change(screen.getByLabelText("Actions (comma-separated)"), {
    target: { value: "read, write" },
  });
}

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
  off.clear();
});

describe("NewPolicyPage", () => {
  it("sends a policy YAML whose scalars are quoted", async () => {
    render(<NewPolicyPage />);

    fireEvent.change(screen.getByLabelText("Name *"), { target: { value: "allow-read" } });
    fireEvent.change(screen.getByLabelText("Description"), { target: { value: "Allow: reads" } });
    fireEvent.change(screen.getByLabelText("Actions (comma-separated)"), {
      target: { value: "read, write" },
    });
    fireEvent.change(screen.getByLabelText("Resources (comma-separated)"), {
      target: { value: '*, kv://a"b' },
    });
    fireEvent.click(screen.getByRole("button", { name: "Create Policy" }));

    await waitFor(() => expect(iam.createPolicy).toHaveBeenCalledTimes(1));
    const calls = iam.createPolicy.mock.calls as unknown as Array<[{ specYaml: string }]>;
    // Only specYaml carries the spec: no duplicate spec or spec_yaml keys.
    expect(calls[0][0]).not.toHaveProperty("spec");
    expect(calls[0][0]).not.toHaveProperty("spec_yaml");
    const lines = calls[0][0].specYaml.split("\n");
    expect(lines).toContain('  name: "allow-read"');
    expect(lines).toContain('  tenant: "t1"');
    expect(lines).toContain('  description: "Allow: reads"');
    expect(lines).toContain('      actions: ["read", "write"]');
    expect(lines).toContain('      resources: ["*", "kv://a\\"b"]');
  });

  it("disables Create Policy while the name is empty", () => {
    render(<NewPolicyPage />);

    const button = screen.getByRole("button", { name: "Create Policy" }) as HTMLButtonElement;
    expect(button.disabled).toBe(true);
  });

  it("disables Create Policy with the reason when the create op is off (#2054)", () => {
    off.add(CREATE_POLICY_OP);
    render(<NewPolicyPage />);

    fireEvent.change(screen.getByLabelText("Name *"), { target: { value: "allow-read" } });
    const button = screen.getByRole("button", { name: "Create Policy" }) as HTMLButtonElement;
    expect(button.getAttribute("data-capability-op")).toBe(CREATE_POLICY_OP);
    expect(button.disabled).toBe(true);
    expect(button.getAttribute("title")).toBe("not-configured: iam");
    fireEvent.click(button);
    expect(iam.createPolicy).not.toHaveBeenCalled();
  });

  it("Validate sends exactly the YAML Create sends and never creates", async () => {
    render(<NewPolicyPage />);
    fillForm();

    fireEvent.click(screen.getByRole("button", { name: "Validate" }));
    await waitFor(() => expect(iam.validatePolicy).toHaveBeenCalledTimes(1));
    expect(await screen.findByText("Policy is valid")).toBeTruthy();
    expect(iam.createPolicy).not.toHaveBeenCalled();

    fireEvent.click(screen.getByRole("button", { name: "Create Policy" }));
    await waitFor(() => expect(iam.createPolicy).toHaveBeenCalledTimes(1));
    const validated = (iam.validatePolicy.mock.calls as unknown as Array<[{ tenantId: string; specYaml: string }]>)[0][0];
    const created = (iam.createPolicy.mock.calls as unknown as Array<[{ specYaml: string }]>)[0][0];
    expect(validated.tenantId).toBe("t1");
    expect(validated.specYaml).toBe(created.specYaml);
  });

  it("a form edit hides the previous verdict", async () => {
    render(<NewPolicyPage />);
    fillForm();
    fireEvent.click(screen.getByRole("button", { name: "Validate" }));
    expect(await screen.findByText("Policy is valid")).toBeTruthy();

    fireEvent.change(screen.getByLabelText("Actions (comma-separated)"), { target: { value: "delete" } });
    expect(screen.queryByText("Policy is valid")).toBeNull();
  });

  it("disables Validate when the validate op is off", () => {
    off.add(VALIDATE_POLICY_OP);
    render(<NewPolicyPage />);
    fillForm();
    const button = screen.getByRole("button", { name: "Validate" }) as HTMLButtonElement;
    expect(button.getAttribute("data-capability-op")).toBe(VALIDATE_POLICY_OP);
    expect(button.disabled).toBe(true);
    fireEvent.click(button);
    expect(iam.validatePolicy).not.toHaveBeenCalled();
  });
});
