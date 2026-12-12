import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { InvitationSummary } from "./invitation-summary";

// #2056: the invitee's page reads the invitation it was sent through the
// SDK's invitation.getByToken (GET /api/v1/invitations/token/{token}).

// AcceptInvitation: a signed-in invitee accepts a pending invitation through
// invitation.accept (POST /api/v1/invitations/accept), behind <Gated>.

const h = vi.hoisted(() => ({
  getByToken: vi.fn(),
  accept: vi.fn(),
  user: null as { id: string; email: string } | null,
  capability: (() => ({ enabled: true })) as (op: string) => { enabled: boolean; reason?: string },
}));
// A stable service object: the summary re-reads when it changes.
const service = { getByToken: h.getByToken, accept: h.accept };

vi.mock("@/hooks", () => ({
  useInvitation: () => ({ service }),
}));

vi.mock("@/hooks/use-capabilities", () => ({
  useCapabilities: () => ({ loading: false, error: undefined, capability: h.capability }),
}));

vi.mock("@/contexts/AuthContext", () => ({
  useOptionalAuth: () => (h.user ? { user: h.user } : null),
}));

const ACCEPT_OP = "POST /api/v1/invitations/accept";

const invitation = {
  id: "7",
  token: "tok-1",
  tenantId: "3",
  email: "invitee@example.com",
  role: "member",
  status: "pending",
  expiresAt: "2030-01-02T03:04:05Z",
  createdAt: "2026-12-01T00:00:00Z",
  invitedById: "1",
};

describe("InvitationSummary", () => {
  beforeEach(() => {
    h.getByToken.mockReset();
    h.accept.mockReset();
    h.user = null;
    h.capability = () => ({ enabled: true });
  });

  afterEach(() => {
    cleanup();
  });

  it("reads the invitation by its token and shows who it invites", async () => {
    h.getByToken.mockResolvedValue({ success: true, data: { invitation } });
    render(<InvitationSummary token="tok-1" />);

    expect(h.getByToken).toHaveBeenCalledWith("tok-1");
    const summary = await screen.findByTestId("invitation-summary");
    expect(summary.textContent).toContain("invitee@example.com");
    expect(summary.textContent).toContain("member");
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("says when the invitation is no longer pending", async () => {
    h.getByToken.mockResolvedValue({
      success: true,
      data: { invitation: { ...invitation, status: "accepted" } },
    });
    render(<InvitationSummary token="tok-1" />);

    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("accepted");
  });

  it("shows the server's error when the token is refused", async () => {
    h.getByToken.mockResolvedValue({
      success: false,
      error: { message: "invitation has expired" },
    });
    render(<InvitationSummary token="old" />);

    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("invitation has expired");
    expect(screen.queryByTestId("invitation-summary")).toBeNull();
  });

  it("shows a failed request's message", async () => {
    h.getByToken.mockRejectedValue(new Error("network down"));
    render(<InvitationSummary token="tok-1" />);

    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("network down");
  });

  it("offers no accept to a signed-out visitor", async () => {
    h.getByToken.mockResolvedValue({ success: true, data: { invitation } });
    render(<InvitationSummary token="tok-1" />);

    await screen.findByTestId("invitation-summary");
    expect(screen.queryByRole("button", { name: "Accept invitation" })).toBeNull();
  });

  it("offers no accept for an invitation that is not pending", async () => {
    h.user = { id: "42", email: "invitee@example.com" };
    h.getByToken.mockResolvedValue({
      success: true,
      data: { invitation: { ...invitation, status: "revoked" } },
    });
    render(<InvitationSummary token="tok-1" />);

    await screen.findByTestId("invitation-summary");
    expect(screen.queryByRole("button", { name: "Accept invitation" })).toBeNull();
  });

  it("accepts a pending invitation as the signed-in user", async () => {
    h.user = { id: "42", email: "invitee@example.com" };
    h.getByToken.mockResolvedValue({ success: true, data: { invitation } });
    h.accept.mockResolvedValue({
      success: true,
      data: { invitation: { ...invitation, status: "accepted" } },
    });
    render(<InvitationSummary token="tok-1" />);

    const button = await screen.findByRole("button", { name: "Accept invitation" });
    expect(button.getAttribute("data-capability-op")).toBe(ACCEPT_OP);
    await act(async () => {
      fireEvent.click(button);
    });

    expect(h.accept).toHaveBeenCalledWith({ token: "tok-1", userId: "42" });
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toBe("This invitation is accepted.");
    expect(screen.queryByRole("button", { name: "Accept invitation" })).toBeNull();
  });

  it("shows the server's refusal of the accept", async () => {
    h.user = { id: "42", email: "invitee@example.com" };
    h.getByToken.mockResolvedValue({ success: true, data: { invitation } });
    h.accept.mockResolvedValue({
      success: false,
      error: { message: "invitation already accepted" },
    });
    render(<InvitationSummary token="tok-1" />);

    const button = await screen.findByRole("button", { name: "Accept invitation" });
    await act(async () => {
      fireEvent.click(button);
    });

    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("invitation already accepted");
    expect(screen.getByRole("button", { name: "Accept invitation" })).toBeTruthy();
  });

  it("holds the accept off when the server disables it", async () => {
    h.user = { id: "42", email: "invitee@example.com" };
    h.capability = () => ({ enabled: false, reason: "accept is not served" });
    h.getByToken.mockResolvedValue({ success: true, data: { invitation } });
    render(<InvitationSummary token="tok-1" />);

    const button = await screen.findByRole("button", { name: "Accept invitation" });
    expect((button as HTMLButtonElement).disabled).toBe(true);
    expect(button.getAttribute("title")).toBe("accept is not served");
  });
});
