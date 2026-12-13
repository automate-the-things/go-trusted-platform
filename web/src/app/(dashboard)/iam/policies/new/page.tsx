'use client';

/**
 * Create Policy page — minimal form that builds a canonical IAM Policy
 * YAML from the entered rules and POSTs it to the platform IAM REST
 * endpoint, then routes back to /iam/policies.
 * Create Policy is gated on the server's tenant policy create capability (#2033).
 */

import React, { useState } from 'react';
import { useRouter } from 'next/navigation';
import { useIAM, useToast, useMutation } from '@/hooks';
import { useAuth } from '@/contexts/AuthContext';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Textarea } from '@/components/ui/textarea';
import { Button } from '@/components/ui/button';
import { Gated } from '@/components/features/capabilities/gated';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { Loader2 } from 'lucide-react';

import type { CreateIAMPolicyRequest } from 'trusted-platform-sdk';
import { buildPolicyYaml } from '@/components/features/iam/policy-yaml';
import { VALIDATE_POLICY_OP } from '@/components/features/iam/policy-validate-card';
import { errorMessage } from '@/lib/backend-unavailable';

/** The server's op the Create Policy button performs (#2054). */
const CREATE_POLICY_OP = 'POST /api/v1/iam/tenants/{tenant}/policies';

export default function NewPolicyPage() {
  const router = useRouter();
  const { toast } = useToast();
  const iam = useIAM();
  const { tenantId, isLoading: authLoading } = useAuth();
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [effect, setEffect] = useState('allow');
  const [actions, setActions] = useState('read');
  const [resources, setResources] = useState('*');

  const policyYaml = (tenant: string) =>
    buildPolicyYaml({ name, tenantId: tenant, description, effect, actions, resources });

  // The verdict is kept with the YAML it was given for and shown only while
  // the form still builds that YAML: any edit hides a stale verdict.
  const [validation, setValidation] = useState<{
    yaml: string;
    result?: { valid: boolean; errors?: string[] };
    error?: string;
  } | null>(null);
  const [validating, setValidating] = useState(false);

  const onValidate = async () => {
    if (!tenantId) return;
    const yaml = policyYaml(tenantId);
    setValidating(true);
    setValidation(null);
    try {
      const r = await iam.validatePolicy({ tenantId, specYaml: yaml });
      if (!r.success) throw new Error(errorMessage(r.error, 'Validation failed'));
      if (!r.data) throw new Error('Empty validation response');
      setValidation({ yaml, result: r.data });
    } catch (err) {
      setValidation({ yaml, error: errorMessage(err) });
    } finally {
      setValidating(false);
    }
  };

  const currentYaml = tenantId ? policyYaml(tenantId) : '';
  const verdict = validation !== null && validation.yaml === currentYaml ? validation : null;

  const createMutation = useMutation(
    async () => {
      if (!tenantId) throw new Error('No tenant available');
      const yaml = policyYaml(tenantId);
      // The SDK maps specYaml to the REST `spec_yaml` field; no other
      // spec keys go on the wire.
      const request: CreateIAMPolicyRequest = {
        tenantId, name, description, specYaml: yaml,
      };
      return iam.createPolicy(request);
    },
    {
      onSuccess: () => {
        toast({ title: 'Policy created', variant: 'success' });
        router.push('/iam/policies');
      },
      onError: (err) => {
        toast({
          title: 'Failed to create policy',
          description: err instanceof Error ? err.message : 'Unknown error',
          variant: 'destructive',
        });
      },
    },
  );

  if (authLoading) {
    return (
      <div className="container mx-auto py-6">
        <Loader2 className="h-6 w-6 animate-spin" />
      </div>
    );
  }

  return (
    <div className="container mx-auto py-6 max-w-2xl">
      <Card>
        <CardHeader>
          <CardTitle>Create Policy</CardTitle>
          <CardDescription>
            Define an ABAC policy with one rule. Use the YAML editor for
            multi-rule policies after creation.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="space-y-2">
            <Label htmlFor="name">Name *</Label>
            <Input
              id="name"
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="allow-read"
            />
          </div>
          <div className="space-y-2">
            <Label htmlFor="description">Description</Label>
            <Input
              id="description"
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder="Allow all reads"
            />
          </div>
          <div className="space-y-2">
            <Label htmlFor="effect">Effect</Label>
            <Select value={effect} onValueChange={setEffect}>
              <SelectTrigger id="effect">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="allow">Allow</SelectItem>
                <SelectItem value="deny">Deny</SelectItem>
              </SelectContent>
            </Select>
          </div>
          <div className="space-y-2">
            <Label htmlFor="actions">Actions (comma-separated)</Label>
            <Input
              id="actions"
              value={actions}
              onChange={(e) => setActions(e.target.value)}
              placeholder="read, write"
            />
          </div>
          <div className="space-y-2">
            <Label htmlFor="resources">Resources (comma-separated)</Label>
            <Textarea
              id="resources"
              value={resources}
              onChange={(e) => setResources(e.target.value)}
              placeholder='*, "kv://config/*"'
              rows={3}
            />
          </div>
          {verdict?.result && (
            <div className="space-y-2">
              <p
                role="status"
                className={verdict.result.valid ? 'text-sm' : 'text-sm text-destructive'}
              >
                {verdict.result.valid ? 'Policy is valid' : 'Policy is not valid'}
              </p>
              {!verdict.result.valid && (verdict.result.errors ?? []).length > 0 && (
                <ul className="list-disc pl-5 text-sm text-destructive">
                  {(verdict.result.errors ?? []).map((e, i) => (
                    <li key={i}>{e}</li>
                  ))}
                </ul>
              )}
            </div>
          )}
          {verdict?.error && (
            <p role="status" className="text-sm text-destructive">
              Validation failed: {verdict.error}
            </p>
          )}
          <div className="flex gap-2 justify-end">
            <Button variant="outline" onClick={() => router.push('/iam/policies')}>
              Cancel
            </Button>
            <Gated op={VALIDATE_POLICY_OP}>
              <Button
                variant="outline"
                onClick={() => void onValidate()}
                disabled={!name || !tenantId || validating}
              >
                {validating ? 'Validating' : 'Validate'}
              </Button>
            </Gated>
            <Gated op={CREATE_POLICY_OP}>
              <Button
                onClick={() => createMutation.mutate(undefined)}
                disabled={!name || createMutation.isLoading}
              >
                {createMutation.isLoading && (
                  <Loader2 className="mr-2 h-4 w-4 animate-spin" />
                )}
                Create Policy
              </Button>
            </Gated>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
