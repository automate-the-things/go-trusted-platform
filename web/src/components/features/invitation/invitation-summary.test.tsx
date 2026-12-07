import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { InvitationSummary } from "./invitation-summary";

// #2056: the invitee's page reads the invitation it was sent through the
// SDK's invitation.getByToken (GET /api/v1/invitations/token/{token}).

const h = vi.hoisted(() => ({ getByToken: vi.fn() }));
// A stable service object: the summary re-reads when it changes.
const service = { getByToken: h.getByToken };

vi.mock("@/hooks", () => ({
  useInvitation: () => ({ service }),
}));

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
});
