export interface NotEnabledProps {
  /** data-testid of the card, by convention "<area>-not-enabled". */
  testId: string;
  /** What is off, for example "The KV store"; the card says "<title> is not enabled on this server". */
  title: string;
  /** The server's reason from GET /api/v1/capabilities; no line when empty. */
  reason?: string;
}

/**
 * NotEnabled is the state a page shows in place of its content when the
 * server does not offer the page's read operation (#2033 outcome 4): the
 * subject, "is not enabled on this server", and the server's reason.
 */
export function NotEnabled({ testId, title, reason }: NotEnabledProps) {
  return (
    <div data-testid={testId} className="rounded-lg border border-border bg-card p-6">
      <div className="font-medium">{`${title} is not enabled on this server`}</div>
      {reason ? <p className="text-sm text-muted-foreground mt-1">{reason}</p> : null}
    </div>
  );
}
