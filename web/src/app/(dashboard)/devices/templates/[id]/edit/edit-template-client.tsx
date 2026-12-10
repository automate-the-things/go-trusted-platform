'use client';

/**
 * Edit Template page: edits a device template's name, description and role.
 *
 * TemplateHandler.UpdateTemplate replaces the whole entity, so Save sends
 * every field of the template back: config exactly as received and the
 * received match_rules as matchRules (#2049).
 */

import { useState } from 'react';
import { useRouter, useParams, usePathname } from 'next/navigation';
import { AlertCircle, ArrowLeft, Loader2 } from 'lucide-react';
import type { DeviceRole, DeviceTemplate } from 'trusted-platform-sdk';
import { resolveDynamicId } from '@/utils/dynamic-route';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Textarea } from '@/components/ui/textarea';
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { Gated } from '@/components/features/capabilities/gated';
import { useToast, useApi, useDevice, useMutation } from '@/hooks';
import { useCapabilities } from '@/hooks/use-capabilities';
import { ASSIGNABLE_DEVICE_ROLES, deviceRoleLabel } from '@/lib/device-role';

export const OP_GET_TEMPLATE = 'GET /api/v1/device/templates/{id:[0-9]+}';
export const OP_UPDATE_TEMPLATE = 'PUT /api/v1/device/templates/{id:[0-9]+}';

export default function EditTemplateClient() {
  const params = useParams<{ id: string }>();
  const pathname = usePathname();
  // Keep the template ID as a string; ids are minted above 2^53.
  const templateId = resolveDynamicId(params, pathname, 'templates');
  const router = useRouter();
  const { toast } = useToast();
  const deviceService = useDevice();
  const { loading: capsLoading, capability } = useCapabilities();
  const getCap = capability(OP_GET_TEMPLATE);

  const {
    data: template,
    isLoading,
    error,
  } = useApi(() => deviceService.getTemplate(templateId), [templateId], {
    enabled: !capsLoading && getCap.enabled,
    onError: (err) => {
      toast({ title: 'Error loading template', description: err.message, variant: 'destructive' });
    },
  });

  const back = () => router.push(`/devices/templates/${templateId}`);

  if (!capsLoading && !getCap.enabled) {
    return (
      <div className="flex flex-col gap-6">
        <Button variant="ghost" className="w-fit" onClick={back}>
          <ArrowLeft className="mr-2 h-4 w-4" />
          Back to Template
        </Button>
        <Card data-testid="template-not-enabled">
          <CardHeader>
            <CardTitle>Device templates are not enabled on this server</CardTitle>
          </CardHeader>
          <CardContent>
            <p className="text-sm text-muted-foreground">{getCap.reason}</p>
          </CardContent>
        </Card>
      </div>
    );
  }

  if (capsLoading || isLoading) {
    return (
      <div className="flex items-center justify-center py-24">
        <div className="text-center">
          <Loader2 className="h-8 w-8 animate-spin mx-auto" />
          <p className="mt-2 text-sm text-muted-foreground">Loading template...</p>
        </div>
      </div>
    );
  }

  if (error || !template) {
    return (
      <div className="flex flex-col gap-6">
        <Button variant="ghost" className="w-fit" onClick={back}>
          <ArrowLeft className="mr-2 h-4 w-4" />
          Back to Template
        </Button>
        <Alert variant="destructive">
          <AlertCircle className="h-4 w-4" />
          <AlertTitle>Error Loading Template</AlertTitle>
          <AlertDescription>{error?.message ?? 'Template not found'}</AlertDescription>
        </Alert>
      </div>
    );
  }

  return <EditTemplateForm templateId={templateId} template={template} onBack={back} />;
}

interface EditTemplateFormProps {
  templateId: string;
  template: DeviceTemplate;
  onBack: () => void;
}

function EditTemplateForm({ templateId, template, onBack }: EditTemplateFormProps) {
  const router = useRouter();
  const { toast } = useToast();
  const deviceService = useDevice();

  const [name, setName] = useState(template.name ?? '');
  const [description, setDescription] = useState(template.description ?? '');
  const [role, setRole] = useState<DeviceRole>(template.role);

  const updateMutation = useMutation(
    () =>
      deviceService.updateTemplate({
        id: templateId,
        name,
        description,
        role,
        config: template.config,
        matchRules: template.match_rules,
        updatedAt: template.updated_at,
      }),
    {
      onSuccess: () => {
        toast({ title: 'Template updated', variant: 'success' });
        router.push(`/devices/templates/${templateId}`);
      },
      onError: (err) => {
        toast({ title: 'Error updating template', description: err.message, variant: 'destructive' });
      },
    }
  );

  const handleSubmit = async (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    try {
      await updateMutation.mutateAsync(undefined);
    } catch {
      // Reported through onError.
    }
  };

  return (
    <div className="flex flex-col gap-6 max-w-2xl">
      <Button variant="ghost" className="w-fit" onClick={onBack}>
        <ArrowLeft className="mr-2 h-4 w-4" />
        Back to Template
      </Button>

      <div>
        <h1 className="text-3xl font-bold tracking-tight">Edit Template</h1>
        <p className="text-muted-foreground">
          Change the template&apos;s name, description and role; its config and match rules are kept as they are
        </p>
      </div>

      <form onSubmit={handleSubmit} className="flex flex-col gap-6">
        <Card>
          <CardHeader>
            <CardTitle>Template</CardTitle>
            <CardDescription>Template {templateId}</CardDescription>
          </CardHeader>
          <CardContent className="grid gap-4">
            <div className="grid gap-2">
              <Label htmlFor="name">Template Name</Label>
              <Input id="name" value={name} onChange={(e) => setName(e.target.value)} required />
            </div>
            <div className="grid gap-2">
              <Label htmlFor="description">Description</Label>
              <Textarea
                id="description"
                value={description}
                onChange={(e) => setDescription(e.target.value)}
              />
            </div>
            <div className="grid gap-2">
              <Label htmlFor="role">Device Role</Label>
              <Select value={role} onValueChange={(value) => setRole(value as DeviceRole)}>
                <SelectTrigger id="role">
                  <SelectValue placeholder="Select device role" />
                </SelectTrigger>
                <SelectContent>
                  {ASSIGNABLE_DEVICE_ROLES.map((r) => (
                    <SelectItem key={r} value={r}>
                      {deviceRoleLabel(r)}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
          </CardContent>
        </Card>

        <div className="flex justify-end gap-3">
          <Button type="button" variant="outline" onClick={onBack}>
            Cancel
          </Button>
          <Gated op={OP_UPDATE_TEMPLATE}>
            <Button type="submit" disabled={updateMutation.isLoading || name.trim() === ''}>
              {updateMutation.isLoading && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}
              Save
            </Button>
          </Gated>
        </div>
      </form>
    </div>
  );
}
