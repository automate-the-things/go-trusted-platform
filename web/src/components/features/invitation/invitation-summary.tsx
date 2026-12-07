"use client";

import * as React from "react";
import type { Invitation } from "trusted-platform-sdk";

import { useInvitation } from "@/hooks";

// #2056: the invitee's view of GET /api/v1/invitations/token/{token}.
//
// The invitee has no session yet, and GET /api/v1/capabilities refuses an
// anonymous caller, so this read cannot go through the capability gate: the
// read itself is the gate. A route the server does not serve answers with
// its error, and that error is what the invitee sees.

type SummaryState =
  | { kind: "loading" }
  | { kind: "loaded"; invitation: Invitation }
  | { kind: "error"; message: string };

export interface InvitationSummaryProps {
  /** The invitation token from the invite link. */
  token: string;
  className?: string;
}

function formatDate(value: string): string {
  const d = new Date(value);
  return Number.isNaN(d.getTime()) ? value : d.toLocaleString();
}

export function InvitationSummary({ token, className }: InvitationSummaryProps) {
  const { service } = useInvitation();
  // The answer is tagged with the token it is for, so a new token shows
  // "loading" until its own read settles.
  const [answer, setAnswer] = React.useState<{ token: string; state: SummaryState } | null>(
    null
  );
  const state: SummaryState =
    answer && answer.token === token ? answer.state : { kind: "loading" };

  React.useEffect(() => {
    let live = true;
    const setState = (next: SummaryState) => setAnswer({ token, state: next });
    service
      .getByToken(token)
      .then((res) => {
        if (!live) return;
        const invitation = res.data?.invitation;
        if (!res.success || !invitation) {
          setState({
            kind: "error",
            message: res.error?.message || "The server returned no invitation",
          });
          return;
        }
        setState({ kind: "loaded", invitation });
      })
      .catch((err: unknown) => {
        if (!live) return;
        setState({
          kind: "error",
          message: err instanceof Error ? err.message : "Failed to load the invitation",
        });
      });
    return () => {
      live = false;
    };
  }, [service, token]);

  if (state.kind === "loading") {
    return <p className={className}>Checking your invitation…</p>;
  }

  if (state.kind === "error") {
    return (
      <p className={className} role="alert">
        This invitation cannot be used: {state.message}
      </p>
    );
  }

  const { invitation } = state;
  return (
    <div className={className}>
      <p data-testid="invitation-summary">
        Invitation for <strong>{invitation.email}</strong> as{" "}
        <strong>{invitation.role}</strong>, valid until {formatDate(invitation.expiresAt)}.
      </p>
      {invitation.status !== "pending" && (
        <p role="alert">This invitation is {invitation.status}.</p>
      )}
    </div>
  );
}
