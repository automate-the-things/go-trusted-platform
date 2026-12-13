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

/** Formats labels as `key=value, key=value`, keys sorted. */
export function formatLabels(labels: Record<string, string> | undefined): string {
  return Object.keys(labels ?? {})
    .sort()
    .map((k) => `${k}=${(labels ?? {})[k]}`)
    .join(', ');
}

/**
 * Parses `key=value, key=value` into labels. Blank input is no labels; an
 * entry without `=` or with an empty key is an error.
 */
export function parseLabels(text: string): { labels: Record<string, string> } | { error: string } {
  const labels: Record<string, string> = {};
  for (const part of text.split(',')) {
    const entry = part.trim();
    if (entry === '') continue;
    const eq = entry.indexOf('=');
    const key = eq < 0 ? '' : entry.slice(0, eq).trim();
    if (key === '') {
      return { error: `Label "${entry}" is not key=value` };
    }
    labels[key] = entry.slice(eq + 1).trim();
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
  const [labels, setLabels] = useState(formatLabels(initialLabels));
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const canSave = !pending;

  const handleSave = async () => {
    if (!canSave) return;
    setPending(true);
    setError(null);
    try {
      const parsed = priority.trim() === '' ? 0 : Number(priority);
      const parsedLabels = parseLabels(labels);
      if ('error' in parsedLabels) {
        setError(parsedLabels.error);
        return;
      }
      await save({ description, priority: parsed, labels: parsedLabels.labels });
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
        <div className="space-y-2">
          <Label htmlFor="policy-edit-labels">Labels (key=value, comma separated)</Label>
          <Input
            id="policy-edit-labels"
            value={labels}
            disabled={pending}
            onChange={(e) => setLabels(e.target.value)}
          />
        </div>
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
