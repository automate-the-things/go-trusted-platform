'use client';

import { useState } from 'react';
import { Button } from '@/components/ui/button';
import { Gated } from '@/components/features/capabilities/gated';
import { Card, CardContent, CardFooter, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';

export interface PolicyEditInput {
  description: string;
  priority: number;
  labels: Record<string, string>;
}

/** One editable label: a key and its value, kept verbatim. */
export interface LabelRow {
  key: string;
  value: string;
}

/** The stored labels as editor rows, keys sorted. */
export function labelRows(labels: Record<string, string> | undefined): LabelRow[] {
  return Object.keys(labels ?? {})
    .sort()
    .map((key) => ({ key, value: (labels ?? {})[key] ?? '' }));
}

/**
 * Builds labels from editor rows. Keys and values are kept verbatim, so a
 * value may hold commas or `=`. A row with neither key nor value is skipped;
 * a row with a blank key, or a key given twice, is an error.
 */
export function labelsFromRows(rows: LabelRow[]): { labels: Record<string, string> } | { error: string } {
  const labels: Record<string, string> = {};
  for (const [i, row] of rows.entries()) {
    if (row.key === '' && row.value === '') continue;
    if (row.key.trim() === '') {
      return { error: `Label ${i + 1} has no key` };
    }
    if (Object.prototype.hasOwnProperty.call(labels, row.key)) {
      return { error: `Label key "${row.key}" is given twice` };
    }
    labels[row.key] = row.value;
  }
  return { labels };
}

export interface PolicyEditCardProps {
  initialDescription: string;
  initialPriority: number;
  /** The policy's stored labels; sent back unchanged unless edited. */
  initialLabels?: Record<string, string> | undefined;
  initialSpecYaml: string;
  save: (input: PolicyEditInput) => Promise<void>;
  onSaved: () => void;
  onCancel: () => void;
}

/** The server's op the Save button performs (#2054). */
export const UPDATE_POLICY_OP = 'PUT /api/v1/iam/tenants/{tenant}/policies/{id}';

/**
 * Edits a policy's description, priority and labels; the caller's save reaches the SDK
 * updatePolicy. The server refuses every non-empty spec_yaml on update, so the
 * spec is shown read-only: to change it, delete and re-create the policy.
 */
export function PolicyEditCard({
  initialDescription,
  initialPriority,
  initialLabels,
  initialSpecYaml,
  save,
  onSaved,
  onCancel,
}: PolicyEditCardProps) {
  const [description, setDescription] = useState(initialDescription);
  const [priority, setPriority] = useState(String(initialPriority));
  const [rows, setRows] = useState<LabelRow[]>(() => labelRows(initialLabels));
  // Untouched labels go back exactly as stored.
  const [labelsEdited, setLabelsEdited] = useState(false);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const canSave = !pending;

  const editRows = (next: LabelRow[]) => {
    setRows(next);
    setLabelsEdited(true);
  };
  const setRow = (index: number, patch: Partial<LabelRow>) =>
    editRows(rows.map((row, i) => (i === index ? { ...row, ...patch } : row)));

  const handleSave = async () => {
    if (!canSave) return;
    setPending(true);
    setError(null);
    try {
      const parsed = priority.trim() === '' ? 0 : Number(priority);
      let nextLabels: Record<string, string> = { ...(initialLabels ?? {}) };
      if (labelsEdited) {
        const built = labelsFromRows(rows);
        if ('error' in built) {
          setError(built.error);
          return;
        }
        nextLabels = built.labels;
      }
      await save({ description, priority: parsed, labels: nextLabels });
      onSaved();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to update policy');
    } finally {
      setPending(false);
    }
  };

  return (
    <Card>
      <CardHeader>
        <CardTitle>Edit policy</CardTitle>
      </CardHeader>
      <CardContent className="space-y-4">
        <div className="space-y-2">
          <Label htmlFor="policy-edit-description">Description</Label>
          <Input
            id="policy-edit-description"
            value={description}
            disabled={pending}
            onChange={(e) => setDescription(e.target.value)}
          />
        </div>
        <div className="space-y-2">
          <Label htmlFor="policy-edit-priority">Priority</Label>
          <Input
            id="policy-edit-priority"
            type="number"
            value={priority}
            disabled={pending}
            onChange={(e) => setPriority(e.target.value)}
          />
        </div>
        <fieldset className="space-y-2" aria-labelledby="policy-edit-labels-legend">
          <p id="policy-edit-labels-legend" className="text-sm font-medium">
            Labels
          </p>
          {rows.length === 0 && <p className="text-xs text-muted-foreground">No labels</p>}
          {rows.map((row, i) => (
            <div key={i} className="flex gap-2">
              <Input
                aria-label={`Label ${i + 1} key`}
                placeholder="key"
                value={row.key}
                disabled={pending}
                onChange={(e) => setRow(i, { key: e.target.value })}
              />
              <Input
                aria-label={`Label ${i + 1} value`}
                placeholder="value"
                value={row.value}
                disabled={pending}
                onChange={(e) => setRow(i, { value: e.target.value })}
              />
              <Button
                variant="outline"
                aria-label={`Remove label ${i + 1}`}
                disabled={pending}
                onClick={() => editRows(rows.filter((_, j) => j !== i))}
              >
                Remove
              </Button>
            </div>
          ))}
          <Button
            variant="outline"
            disabled={pending}
            onClick={() => editRows([...rows, { key: '', value: '' }])}
          >
            Add label
          </Button>
        </fieldset>
        <div className="space-y-2">
          <p id="policy-edit-spec-label" className="text-sm font-medium">
            Spec (YAML, read-only)
          </p>
          <pre
            aria-labelledby="policy-edit-spec-label"
            className="font-mono text-xs whitespace-pre-wrap rounded-md border bg-muted p-3"
          >
            {initialSpecYaml}
          </pre>
          <p className="text-xs text-muted-foreground">
            To change the spec, delete and re-create the policy
          </p>
        </div>
        {error && (
          <p role="alert" className="text-sm text-destructive">
            {error}
          </p>
        )}
      </CardContent>
      <CardFooter className="flex justify-end gap-2">
        <Button variant="outline" onClick={onCancel} disabled={pending}>
          Cancel
        </Button>
        <Gated op={UPDATE_POLICY_OP}>
          <Button onClick={() => void handleSave()} disabled={!canSave}>
            {pending ? 'Saving' : 'Save'}
          </Button>
        </Gated>
      </CardFooter>
    </Card>
  );
}
