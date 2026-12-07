/**
 * Helpers of the real-server capability-gate sweep (#2033 slice 8, epic
 * #1665): the static dashboard routes it visits, and the comparison of one
 * gated control with the daemon's capability listing. Plain node modules only,
 * so capability-sweep.check.ts runs them without a browser.
 */
import fs from 'node:fs';
import path from 'node:path';

/** The hook's reason while the capabilities read runs (web/src/hooks/use-capabilities.ts). */
export const LOADING_REASON = 'checking server capabilities';
/** The hook's reason for an op the daemon does not list. */
export const NOT_OFFERED_REASON = 'not offered by this server';

/** One entry of the daemon's listing, as the sweep reads it. */
export interface SweepCapability {
  op: string;
  enabled: boolean;
  reason?: string;
}

/** What the page shows for one element `Gated` rendered. */
export interface GatedControl {
  op: string;
  /** The `data-capability-enabled` attribute. */
  enabled: string | null;
  disabled: boolean;
  title: string | null;
  /** `data-integration-gap="true"`: the page holds it off with its own reason. */
  integrationGap: boolean;
}

/**
 * The URL of every page.tsx under appDir (the `(dashboard)` route group),
 * sorted. Route groups `(name)` add no URL segment; a dynamic segment
 * `[name]` needs an ID the sweep does not have, so its pages are skipped.
 */
export function staticDashboardRoutes(appDir: string): string[] {
  const routes: string[] = [];
  const walk = (dir: string, segments: string[]): void => {
    for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
      if (ent.isFile() && ent.name === 'page.tsx') {
        routes.push('/' + segments.join('/'));
      } else if (ent.isDirectory() && !ent.name.startsWith('[')) {
        const group = ent.name.startsWith('(') && ent.name.endsWith(')');
        walk(path.join(dir, ent.name), group ? segments : [...segments, ent.name]);
      }
    }
  };
  walk(appDir, []);
  return routes.sort();
}

/**
 * Why the control disagrees with the daemon, or undefined when it agrees.
 * An op the daemon offers sets data-capability-enabled="true" and leaves the
 * control's own disabled state alone; one it does not offer (or does not
 * list) is disabled with the daemon's reason as its title.
 */
export function gateMismatch(caps: readonly SweepCapability[], control: GatedControl): string | undefined {
  if (control.title === LOADING_REASON) {
    return `still "${LOADING_REASON}"`;
  }
  if (control.integrationGap) {
    if (control.enabled !== 'false' || !control.disabled || !control.title) {
      return 'an integration gap must be disabled with its own reason as title';
    }
    return undefined;
  }
  const cap = caps.find((c) => c.op === control.op);
  const wantEnabled = cap?.enabled ?? false;
  if (control.enabled !== String(wantEnabled)) {
    return `data-capability-enabled ${control.enabled}, the server answers ${wantEnabled}`;
  }
  if (wantEnabled) {
    return undefined;
  }
  if (!control.disabled) {
    return 'not disabled although the server does not offer it';
  }
  const wantReason = cap ? (cap.reason ?? '') : NOT_OFFERED_REASON;
  if ((control.title ?? '') !== wantReason) {
    return `title "${control.title ?? ''}", the server's reason "${wantReason}"`;
  }
  return undefined;
}
