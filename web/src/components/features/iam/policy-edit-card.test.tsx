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

import { PolicyEditCard, labelRows, labelsFromRows, type PolicyEditInput } from './policy-edit-card';

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

function renderCard(overrides: {
  initialLabels?: Record<string, string>;
  save?: (input: PolicyEditInput) => Promise<void>;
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
      initialLabels={overrides.initialLabels ?? { team: 'ops', env: 'prod' }}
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
const labelKey = (n: number) => screen.getByLabelText(`Label ${n} key`) as HTMLInputElement;
const labelValue = (n: number) => screen.getByLabelText(`Label ${n} value`) as HTMLInputElement;
// The server refuses every non-empty spec_yaml on update, so the card offers
// no spec field to edit.
const expectNoSpecField = () => expect(screen.queryByLabelText('Spec (YAML)')).toBeNull();
const saveButton = () => screen.getByRole('button', { name: 'Save' }) as HTMLButtonElement;

describe('PolicyEditCard', () => {
  it('starts the fields with the initial values and offers no spec field', () => {
    renderCard();
    expect(description().value).toBe('old desc');
    expect(priority().type).toBe('number');
    expect(priority().value).toBe('3');
    expectNoSpecField();
    expect(screen.getByText('To change the spec, delete and re-create the policy')).toBeTruthy();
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
    expect(save).toHaveBeenCalledWith({});
  });

  it('sends only the description on a description-only edit, so a priority changed meanwhile survives', async () => {
    const { save, onSaved } = renderCard();
    fireEvent.change(description(), { target: { value: 'only the description' } });
    fireEvent.click(saveButton());
    await waitFor(() => expect(onSaved).toHaveBeenCalledTimes(1));
    const input = vi.mocked(save).mock.calls[0]?.[0] as PolicyEditInput;
    expect(input).toEqual({ description: 'only the description' });
    expect('priority' in input).toBe(false);
    expect('labels' in input).toBe(false);
  });

  it('keeps the stored labels on a description-only edit', async () => {
    const { save, onSaved } = renderCard();
    expect(labelKey(1).value).toBe('env');
    expect(labelValue(1).value).toBe('prod');
    fireEvent.change(description(), { target: { value: 'only the description' } });
    fireEvent.click(saveButton());
    await waitFor(() => expect(onSaved).toHaveBeenCalledTimes(1));
    expect(save).toHaveBeenCalledWith({ description: 'only the description' });
  });

  it('keeps a label value holding commas and = on a description-only edit', async () => {
    const stored = { zone: 'east,region=west' };
    const { save, onSaved } = renderCard({ initialLabels: stored });
    expect(labelValue(1).value).toBe('east,region=west');
    fireEvent.change(description(), { target: { value: 'only the description' } });
    fireEvent.click(saveButton());
    await waitFor(() => expect(onSaved).toHaveBeenCalledTimes(1));
    expect(save).toHaveBeenCalledWith({ description: 'only the description' });
  });

  it('saves edited labels verbatim, added and removed rows included', async () => {
    const { save, onSaved } = renderCard();
    // Rows are sorted by key: 1 = env, 2 = team.
    fireEvent.change(labelValue(2), { target: { value: 'sec,ops' } });
    fireEvent.click(screen.getByRole('button', { name: 'Remove label 1' }));
    fireEvent.click(screen.getByRole('button', { name: 'Add label' }));
    fireEvent.change(labelKey(2), { target: { value: 'tier' } });
    fireEvent.change(labelValue(2), { target: { value: 'a=b' } });
    fireEvent.click(saveButton());
    await waitFor(() => expect(onSaved).toHaveBeenCalledTimes(1));
    expect(save).toHaveBeenCalledWith({ labels: { team: 'sec,ops', tier: 'a=b' } });
  });

  it('keeps a stored __proto__ label when another label is edited', async () => {
    // The REST labels are a string map; JSON.parse makes "__proto__" an own key.
    const stored = JSON.parse('{"__proto__":"kept","team":"ops"}') as Record<string, string>;
    const { save, onSaved } = renderCard({ initialLabels: stored });
    // Rows are sorted by key: 1 = __proto__, 2 = team.
    fireEvent.change(labelValue(2), { target: { value: 'sec' } });
    fireEvent.click(saveButton());
    await waitFor(() => expect(onSaved).toHaveBeenCalledTimes(1));
    const labels = (vi.mocked(save).mock.calls[0]?.[0] as PolicyEditInput).labels ?? {};
    expect(Object.prototype.hasOwnProperty.call(labels, '__proto__')).toBe(true);
    expect(JSON.stringify(labels)).toBe('{"__proto__":"kept","team":"sec"}');
  });

  it('refuses a label with no key in place without saving', async () => {
    const { save, onSaved } = renderCard();
    fireEvent.change(labelKey(1), { target: { value: '' } });
    fireEvent.click(saveButton());
    const alert = await screen.findByRole('alert');
    expect(alert.textContent).toContain('Label 1 has no key');
    expect(save).not.toHaveBeenCalled();
    expect(onSaved).not.toHaveBeenCalled();
  });

  it('refuses a key given twice in place without saving', async () => {
    const { save } = renderCard();
    fireEvent.change(labelKey(2), { target: { value: 'env' } });
    fireEvent.click(saveButton());
    const alert = await screen.findByRole('alert');
    expect(alert.textContent).toContain('Label key "env" is given twice');
    expect(save).not.toHaveBeenCalled();
  });

  it('cancels without saving', () => {
    const { save, onCancel } = renderCard();
    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
    expect(onCancel).toHaveBeenCalledTimes(1);
    expect(save).not.toHaveBeenCalled();
  });
});

describe('labelRows / labelsFromRows', () => {
  it('lists stored labels sorted by key', () => {
    expect(labelRows(undefined)).toEqual([]);
    expect(labelRows({ b: '2', a: '1' })).toEqual([
      { key: 'a', value: '1' },
      { key: 'b', value: '2' },
    ]);
  });

  it('round-trips values holding commas, = and spaces', () => {
    const stored = { zone: 'east,region=west', note: ' padded ', empty: '' };
    expect(labelsFromRows(labelRows(stored))).toEqual({ labels: stored });
  });

  it('round-trips a __proto__ key as an own label', () => {
    const stored = JSON.parse('{"__proto__":"x","a":"1"}') as Record<string, string>;
    const built = labelsFromRows(labelRows(stored));
    if (!('labels' in built)) throw new Error('unexpected error');
    expect(Object.keys(built.labels).sort()).toEqual(['__proto__', 'a']);
    expect(JSON.stringify(built.labels)).toContain('"__proto__":"x"');
  });

  it('skips a blank row', () => {
    expect(labelsFromRows([{ key: '', value: '' }])).toEqual({ labels: {} });
  });

  it('refuses a blank key and a repeated key', () => {
    expect(labelsFromRows([{ key: ' ', value: 'v' }])).toEqual({ error: 'Label 1 has no key' });
    expect(
      labelsFromRows([
        { key: 'a', value: '1' },
        { key: 'a', value: '2' },
      ]),
    ).toEqual({ error: 'Label key "a" is given twice' });
  });
});
