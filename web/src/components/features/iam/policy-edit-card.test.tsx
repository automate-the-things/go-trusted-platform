import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

// The write controls are capability-gated (#2054); these cases run with
// every op offered.
vi.mock('@/hooks/use-capabilities', () => ({
  useCapabilities: () => ({
    loading: false,
    error: undefined,
    capability: () => ({ enabled: true }),
  }),
}));

import { PolicyEditCard } from './policy-edit-card';

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

function renderCard(overrides: {
  save?: (input: { description: string; priority: number; specYaml?: string }) => Promise<void>;
  onSaved?: () => void;
  onCancel?: () => void;
} = {}) {
  const save = overrides.save ?? vi.fn().mockResolvedValue(undefined);
  const onSaved = overrides.onSaved ?? vi.fn();
  const onCancel = overrides.onCancel ?? vi.fn();
  render(
    <PolicyEditCard
      initialDescription="old desc"
      initialPriority={3}
      initialSpecYaml={'rules:\n  - allow\n'}
      save={save}
      onSaved={onSaved}
      onCancel={onCancel}
    />,
  );
  return { save, onSaved, onCancel };
}

const description = () => screen.getByLabelText('Description') as HTMLInputElement;
const priority = () => screen.getByLabelText('Priority') as HTMLInputElement;
// The spec is edited in place and sent through updatePolicy as specYaml.
const spec = () => screen.getByLabelText('Spec (YAML)') as HTMLTextAreaElement;
const saveButton = () => screen.getByRole('button', { name: 'Save' }) as HTMLButtonElement;

describe('PolicyEditCard', () => {
  it('starts the fields with the initial values, the spec editable', () => {
    renderCard();
    expect(description().value).toBe('old desc');
    expect(priority().type).toBe('number');
    expect(priority().value).toBe('3');
    expect(spec().value).toBe('rules:\n  - allow\n');
    expect(spec().readOnly).toBe(false);
    expect(screen.queryByText(/delete and re-create/i)).toBeNull();
  });

  it('sends an edited spec as specYaml', async () => {
    const { save, onSaved } = renderCard();
    fireEvent.change(spec(), { target: { value: 'rules:\n  - deny\n' } });
    fireEvent.click(saveButton());
    await waitFor(() => expect(onSaved).toHaveBeenCalledTimes(1));
    expect(save).toHaveBeenCalledWith({ description: 'old desc', priority: 3, specYaml: 'rules:\n  - deny\n' });
  });

  it('reports a refused spec change as unsupported, never suggesting a delete', async () => {
    const save = vi.fn().mockRejectedValue(new Error('spec_yaml update not supported'));
    const { onSaved } = renderCard({ save });
    fireEvent.change(spec(), { target: { value: 'rules:\n  - deny\n' } });
    fireEvent.click(saveButton());
    const alert = await screen.findByRole('alert');
    expect(alert.textContent).toContain('spec_yaml update not supported');
    expect(alert.textContent).toContain('The server did not accept the spec change');
    expect(alert.textContent).not.toMatch(/delete/i);
    expect(onSaved).not.toHaveBeenCalled();
    expect(spec().value).toBe('rules:\n  - deny\n');
  });

  it('saves the edited description and priority only, then reports saved', async () => {
    const { save, onSaved } = renderCard();
    fireEvent.change(description(), { target: { value: 'new desc' } });
    fireEvent.change(priority(), { target: { value: '7' } });
    fireEvent.click(saveButton());
    await waitFor(() => expect(onSaved).toHaveBeenCalledTimes(1));
    expect(save).toHaveBeenCalledTimes(1);
    expect(save).toHaveBeenCalledWith({ description: 'new desc', priority: 7 });
  });

  it('shows a refused save in place and keeps the edited description', async () => {
    const save = vi.fn().mockRejectedValue(new Error('policy update refused'));
    const { onSaved } = renderCard({ save });
    fireEvent.change(description(), { target: { value: 'edited desc' } });
    fireEvent.click(saveButton());
    const alert = await screen.findByRole('alert');
    expect(alert.textContent).toContain('policy update refused');
    expect(onSaved).not.toHaveBeenCalled();
    expect(description().value).toBe('edited desc');
  });

  it('enables Save with the fields unchanged', async () => {
    const { save, onSaved } = renderCard();
    expect(saveButton().disabled).toBe(false);
    fireEvent.click(saveButton());
    await waitFor(() => expect(onSaved).toHaveBeenCalledTimes(1));
    expect(save).toHaveBeenCalledTimes(1);
    expect(save).toHaveBeenCalledWith({ description: 'old desc', priority: 3 });
  });

  it('cancels without saving', () => {
    const { save, onCancel } = renderCard();
    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
    expect(onCancel).toHaveBeenCalledTimes(1);
    expect(save).not.toHaveBeenCalled();
  });
});
