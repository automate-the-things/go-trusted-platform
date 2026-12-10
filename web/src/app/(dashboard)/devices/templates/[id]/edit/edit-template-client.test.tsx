import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { ok, stubControlPlane, withControlPlane, type Answer } from '@/test/control-plane-fetch';
import EditTemplateClient from './edit-template-client';

// #2049 slice 3: TemplateHandler.UpdateTemplate replaces the whole entity, so
// the edit page sends every field of the template back, config and match
// rules exactly as received, with only the edited fields changed.

const { push } = vi.hoisted(() => ({ push: vi.fn() }));

vi.mock('next/navigation', () => ({
  useParams: () => ({ id: '42' }),
  usePathname: () => '/devices/templates/42/edit',
  useRouter: () => ({ push, back: vi.fn() }),
  useSearchParams: () => new URLSearchParams(''),
}));

const TEMPLATE_PATH = '/api/v1/device/templates/42';
const PUT_OP = 'PUT /api/v1/device/templates/{id:[0-9]+}';

const CONFIG = { network: { hostname: 'edge', dns: ['192.0.2.53'] }, tpm: { enabled: true } };
const MATCH_RULES = { serial_prefix: 'SN-', mac_prefix: '02:00:00', custom_attributes: { site: 'lab' } };

const GET_OP = 'GET /api/v1/device/templates/{id:[0-9]+}';

function cap(op: string, enabled: boolean) {
  return enabled ? { op, kind: 'route', enabled: true } : { op, kind: 'route', enabled: false, reason: 'forbidden' };
}

function caps(putEnabled: boolean, getEnabled = true): Answer {
  const capabilities = [cap(GET_OP, getEnabled), cap(PUT_OP, putEnabled)];
  return ok({ capabilities, total: 2, enabled: capabilities.filter((c) => c.enabled).length });
}

async function renderPage(putEnabled = true) {
  const sent = stubControlPlane({
    [`GET ${TEMPLATE_PATH}`]: ok({
      id: '42',
      tenant_id: '1',
      name: 'edge-node',
      description: 'Edge nodes',
      role: 'edge',
      config: CONFIG,
      match_rules: MATCH_RULES,
      created_at: '2026-01-01T00:00:00Z',
      updated_at: '2026-01-01T00:00:00Z',
    }),
    'GET /api/v1/capabilities': caps(putEnabled),
    [`PUT ${TEMPLATE_PATH}`]: ok({ id: '42', name: 'edge-node-2' }),
  });
  render(withControlPlane(<EditTemplateClient />));
  await screen.findByRole('heading', { level: 1, name: 'Edit Template' });
  return sent;
}

describe('EditTemplateClient', () => {
  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
    push.mockReset();
  });

  it('sends config and match rules back unchanged with the edited name', async () => {
    const sent = await renderPage();

    const name = screen.getByLabelText('Template Name') as HTMLInputElement;
    expect(name.value).toBe('edge-node');
    fireEvent.change(name, { target: { value: 'edge-node-2' } });

    const save = await screen.findByRole('button', { name: 'Save' });
    await waitFor(() => expect(save.getAttribute('data-capability-enabled')).toBe('true'));
    await act(async () => {
      fireEvent.click(save);
    });

    await waitFor(() => expect(sent.some((r) => r.method === 'PUT')).toBe(true));
    const put = sent.find((r) => r.method === 'PUT' && r.path === TEMPLATE_PATH);
    expect(put?.body).toEqual({
      id: '42',
      name: 'edge-node-2',
      description: 'Edge nodes',
      role: 'edge',
      config: CONFIG,
      match_rules: MATCH_RULES,
      updated_at: '2026-01-01T00:00:00Z',
    });
    await waitFor(() => expect(push).toHaveBeenCalledWith('/devices/templates/42'));
  });

  // <Gated> never hides a control (#2058): without the PUT capability Save is
  // shown disabled and sends nothing.
  it('hides Save without the PUT capability', async () => {
    const sent = await renderPage(false);

    const save = await screen.findByRole('button', { name: 'Save' });
    await waitFor(() => {
      expect(save.getAttribute('data-capability-op')).toBe(PUT_OP);
      expect(save.getAttribute('data-capability-enabled')).toBe('false');
    });
    expect((save as HTMLButtonElement).disabled).toBe(true);
    await act(async () => {
      fireEvent.click(save);
    });

    expect(sent.some((r) => r.method === 'PUT')).toBe(false);
  });

  it('shows the not-enabled state and reads nothing without the GET capability', async () => {
    const sent = stubControlPlane({
      [`GET ${TEMPLATE_PATH}`]: ok({ id: '42', name: 'edge-node', role: 'edge' }),
      'GET /api/v1/capabilities': caps(true, false),
    });
    render(withControlPlane(<EditTemplateClient />));

    await screen.findByTestId('template-not-enabled');
    expect(screen.getByText('forbidden')).toBeTruthy();
    expect(screen.queryByRole('heading', { level: 1, name: 'Edit Template' })).toBeNull();
    expect(sent.some((r) => r.method === 'GET' && r.path === TEMPLATE_PATH)).toBe(false);
  });
});
