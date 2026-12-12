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
  /** Set only when the spec was edited; an unchanged spec is not sent. */
  specYaml?: string;
}

export interface PolicyEditCardProps {
  initialDescription: string;
  initialPriority: number;
  initialSpecYaml: string;
  save: (input: PolicyEditInput) => Promise<void>;
  onSaved: () => void;
  onCancel: () => void;
}

/**
 * Edits a policy's description, priority and spec; the caller's save reaches
 * the SDK updatePolicy, which sends the spec as spec_yaml. The spec goes out
 * only when it was edited, so a description or priority change never depends
 * on the server accepting a spec update; a refused spec change is reported in
 * place as unsupported.
 */
/** The server's op the Save button performs (#2054). */
export const UPDATE_POLICY_OP = 'PUT /api/v1/iam/tenants/{tenant}/policies/{id}';

export function PolicyEditCard({
  initialDescription,
  initialPriority,
  initialSpecYaml,
  save,
  onSaved,
  onCancel,
}: PolicyEditCardProps) {
  const [description, setDescription] = useState(initialDescription);
  const [priority, setPriority] = useState(String(initialPriority));
  const [specYaml, setSpecYaml] = useState(initialSpecYaml);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const canSave = !pending;

  const handleSave = async () => {
    if (!canSave) return;
    setPending(true);
    setError(null);
    try {
      const parsed = priority.trim() === '' ? 0 : Number(priority);
      const specChanged = specYaml !== initialSpecYaml;
      await save(specChanged ? { description, priority: parsed, specYaml } : { description, priority: parsed });
      onSaved();
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Failed to update policy';
      setError(
        specYaml !== initialSpecYaml
          ? `${msg}. The server did not accept the spec change; the stored spec is unchanged.`
          : msg,
      );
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
          <Label htmlFor="policy-edit-spec">Spec (YAML)</Label>
          <textarea
            id="policy-edit-spec"
            className="w-full min-h-[160px] rounded-md border bg-background p-2 font-mono text-xs"
            value={specYaml}
            disabled={pending}
            onChange={(e) => setSpecYaml(e.target.value)}
          />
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
