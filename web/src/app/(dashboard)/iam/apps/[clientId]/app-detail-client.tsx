'use client';

import { useRef, useState } from 'react';
import { useParams, usePathname, useRouter } from 'next/navigation';
import { ArrowLeft, KeyRound, Loader2, Trash2 } from 'lucide-react';
import { resolveDynamicId } from '@/utils/dynamic-route';
import { backendUnavailableReason, errorMessage } from '@/lib/backend-unavailable';
import { useAuth } from '@/contexts/AuthContext';
import { useIAM, useApi, useMutation, useToast } from '@/hooks';
import { Button } from '@/components/ui/button';
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { Gated } from '@/components/features/capabilities/gated';
import { NotEnabled } from '@/components/features/capabilities/not-enabled';
import { useCapabilities } from '@/hooks/use-capabilities';

import { AppRenameForm } from '@/components/features/iam/app-rename-form';

// Application record as the REST API sends it: camelCase or snake_case keys (#445).
interface AppWire {
  clientId?: string;
  client_id?: string;
  name?: string;
  redirect_uris?: string[];
  redirectUris?: string[];
  grant_types?: string[];
  grantTypes?: string[];
  response_types?: string[];
  responseTypes?: string[];
  resource_prefix?: string;
  resourcePrefix?: string;
  created_at?: string;
  createdAt?: string;
}

// The record the page shows, in one spelling: camelCase only, so a later
// merge can never leave a stale snake_case value shadowing a fresh one.
interface AppView {
  name?: string;
  redirectUris: string[];
  grantTypes: string[];
  responseTypes: string[];
  resourcePrefix?: string;
  createdAt?: string;
}

function toAppView(raw: AppWire | null | undefined): AppView {
  const r = raw ?? {};
  return {
    name: r.name,
    redirectUris: r.redirectUris ?? r.redirect_uris ?? [],
    grantTypes: r.grantTypes ?? r.grant_types ?? [],
    responseTypes: r.responseTypes ?? r.response_types ?? [],
    resourcePrefix: r.resourcePrefix ?? r.resource_prefix,
    createdAt: r.createdAt || r.created_at,
  };
}

// The app record inside a GetApp/UpdateApp reply, wrapped in `app` or bare.
function unwrapApp(value: unknown): AppWire | null {
  const raw = value as (AppWire & { app?: AppWire }) | null | undefined;
  return raw?.app ?? raw ?? null;
}

/**
 * The server's op the Rotate Secret action performs (#2054). The detail page
 * carries it so any app is rotatable by its client ID, not only the apps on
 * the first page of the list.
 */
const ROTATE_OP = 'POST /api/v1/iam/tenants/{tenant}/apps/{id}/rotate';

export default function AppDetailClient() {
  const params = useParams();
  const pathname = usePathname();
  const router = useRouter();
  const { tenantId } = useAuth();
  const iam = useIAM();
  const { toast } = useToast();

  // Apps use `clientId` not `id` as the path param.
  const clientId = resolveDynamicId(params, pathname, 'apps', 'clientId');

  const { loading: capsLoading, capability } = useCapabilities();
  const getCap = capability('GET /api/v1/iam/tenants/{tenant}/apps/{id}');
  const canGet = !capsLoading && getCap.enabled;

  const { data: app, isLoading, error, mutate: setApp } = useApi(
    () => {
      if (!tenantId) return Promise.reject(new Error('No tenant ID'));
      return iam.getApp(tenantId, clientId);
    },
    [tenantId, clientId, canGet],
    { enabled: canGet },
  );

  const deleteMutation = useMutation(
    async () => {
      if (!tenantId) throw new Error('No tenant ID');
      return iam.deleteApp(tenantId, clientId);
    },
    {
      onSuccess: () => {
        toast({ title: 'Application deleted', variant: 'success' });
        router.push('/iam/apps');
      },
      onError: (err) => {
        toast({
          title: 'Failed to delete application',
          description: err instanceof Error ? err.message : 'Unknown error',
          variant: 'destructive',
        });
      },
    },
  );

  // The rotated secret is shown once, until dismissed. One rotation at a
  // time: a second would invalidate the secret the first shows. The ref
  // guards the handler at once, the state disables the action.
  const [rotatedSecret, setRotatedSecret] = useState<string | null>(null);
  const rotatingRef = useRef(false);
  const [rotating, setRotating] = useState(false);

  const rotateMutation = useMutation(
    async () => {
      if (!tenantId) throw new Error('No tenant ID');
      return iam.rotateAppSecret(tenantId, clientId);
    },
    {
      onSuccess: (data) => {
        rotatingRef.current = false;
        setRotating(false);
        // The REST handler writes snake_case client_secret; the SDK type
        // names it clientSecret.
        const secret =
          data?.clientSecret ?? (data as { client_secret?: string } | undefined)?.client_secret;
        if (!secret) {
          // The old secret is gone but no new one came back: never report
          // success, and never leave an earlier secret on screen.
          setRotatedSecret(null);
          toast({
            title: 'Secret rotated, but no new secret was returned',
            description:
              'The old client secret no longer works. Rotate again to obtain a new secret.',
            variant: 'destructive',
          });
          return;
        }
        setRotatedSecret(secret);
        toast({ title: 'Client secret rotated', variant: 'success' });
      },
      onError: (err) => {
        rotatingRef.current = false;
        setRotating(false);
        toast({
          title: 'Error rotating secret',
          description: errorMessage(err),
          variant: 'destructive',
        });
      },
    },
  );

  const handleRotate = (name: string) => {
    if (rotatingRef.current) return;
    if (
      !window.confirm(
        `Rotate the client secret of "${name}"? The current secret stops working at once.`,
      )
    ) {
      return;
    }
    rotatingRef.current = true;
    setRotating(true);
    // The confirmed rotation invalidates any secret an earlier one showed,
    // whether or not its answer arrives: clear it now, as the list does.
    setRotatedSecret(null);
    rotateMutation.mutate(undefined);
  };

  // Set only when the server answers 501/503 to a rename: the backend lacks
  // App Update on this deployment, so Save stays disabled with the reason.
  const [updateUnavailable, setUpdateUnavailable] = useState<string | undefined>(undefined);

  const updateMutation = useMutation(
    async (name: string) => {
      if (!tenantId) throw new Error('No tenant ID');
      // Rename sends the name alone: the REST UpdateApp treats absent
      // redirect URIs and grant types as unchanged, so the page never
      // rewrites them from a possibly stale copy of the record.
      const response = await iam.updateApp({ tenantId, clientId, name });
      // A PUT the server answers with an empty body is still a success:
      // without data the mutation would fail as an empty response and the
      // page would keep showing the old name.
      if (response.error === undefined && response.data === undefined) {
        return { ...response, data: {} as NonNullable<typeof response.data> };
      }
      return response;
    },
    {
      onSuccess: (updated, name) => {
        toast({ title: 'Application updated', variant: 'success' });
        // Show the app UpdateApp answered (the submitted name when the answer
        // carries none): a GetApp re-read can still return the old name.
        // The SDK maps the server's reply to camelCase data.app.
        // When the reply carries the record (its client ID), the record is
        // the server's word on every field, empty lists included; an empty
        // reply leaves the fields the name-only PUT did not touch.
        const returned = updated?.app;
        const newName = returned?.name || name;
        setApp((prev) => {
          const current = toAppView(unwrapApp(prev));
          const next: AppView = returned?.clientId
            ? {
                ...toAppView(returned as AppWire),
                name: newName,
                createdAt: returned.createdAt || current.createdAt,
              }
            : { ...current, name: newName };
          return { app: next } as unknown as NonNullable<typeof prev>;
        });
      },
      onError: (err) => {
        // A 501 or not-configured 503: the backend cannot rename apps on
        // this deployment, so Save is held off with the server's words.
        const reason = backendUnavailableReason(err);
        if (reason) {
          setUpdateUnavailable(reason);
        }
        toast({
          title: 'Failed to update application',
          description: errorMessage(err),
          variant: 'destructive',
        });
      },
    },
  );

  if (!capsLoading && !getCap.enabled) {
    return <NotEnabled testId="app-not-enabled" title="Application" reason={getCap.reason} />;
  }

  if (capsLoading || isLoading) {
    return (
      <div className="container mx-auto py-6 flex items-center gap-2">
        <Loader2 className="h-5 w-5 animate-spin" />
        <span>Loading application…</span>
      </div>
    );
  }

  if (error) {
    return (
      <div className="container mx-auto py-6 space-y-4">
        <Button variant="ghost" size="sm" onClick={() => router.push('/iam/apps')}>
          <ArrowLeft className="h-4 w-4 mr-2" /> Back to Applications
        </Button>
        <Card>
          <CardContent className="py-6">
            <p className="text-destructive">
              Error loading application: {error.message}
            </p>
          </CardContent>
        </Card>
      </div>
    );
  }

  // Reads the REST wire shape, which differs from the SDK/proto declaration — #445; typed once that contract is decided.
  const a: AppView = toAppView(unwrapApp(app));
  const { redirectUris, grantTypes, responseTypes } = a;

  return (
    <div className="container mx-auto py-6 space-y-6">
      <div className="flex items-center justify-between">
        <Button variant="ghost" size="sm" onClick={() => router.push('/iam/apps')}>
          <ArrowLeft className="h-4 w-4 mr-2" /> Back to Applications
        </Button>
        <div className="flex items-center gap-2">
          <Gated op={ROTATE_OP}>
            <Button
              variant="outline"
              disabled={rotating}
              onClick={() => handleRotate(a.name || clientId)}
            >
              <KeyRound className="h-4 w-4 mr-2" /> Rotate Secret
            </Button>
          </Gated>
          <Gated op="DELETE /api/v1/iam/tenants/{tenant}/apps/{id}">
            <Button
              variant="destructive"
              disabled={deleteMutation.isLoading}
              onClick={() => {
                if (window.confirm(`Delete application "${a.name || clientId}"?`)) {
                  deleteMutation.mutate(undefined);
                }
              }}
            >
              <Trash2 className="h-4 w-4 mr-2" /> Delete
            </Button>
          </Gated>
        </div>
      </div>

      {rotatedSecret && (
        <Card data-testid="app-rotated-secret">
          <CardHeader>
            <CardTitle>New client secret</CardTitle>
            <CardDescription>
              Copy it now: it is shown once and cannot be read again.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-2">
            <code className="block break-all font-mono text-sm">{rotatedSecret}</code>
            <Button variant="ghost" size="sm" onClick={() => setRotatedSecret(null)}>
              Dismiss
            </Button>
          </CardContent>
        </Card>
      )}

      <Card>
        <CardHeader>
          <CardTitle>{a.name || clientId}</CardTitle>
          <CardDescription className="font-mono text-xs">{clientId}</CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <div>
            <h3 className="text-sm font-medium mb-2">Grant Types</h3>
            <div className="flex flex-wrap gap-1">
              {grantTypes.length === 0 ? (
                <span className="text-sm text-muted-foreground">— none —</span>
              ) : (
                grantTypes.map((g) => (
                  <Badge key={g} variant="outline">
                    {g}
                  </Badge>
                ))
              )}
            </div>
          </div>
          <div>
            <h3 className="text-sm font-medium mb-2">Redirect URIs</h3>
            {redirectUris.length === 0 ? (
              <span className="text-sm text-muted-foreground">— none —</span>
            ) : (
              <ul className="text-sm space-y-1">
                {redirectUris.map((u) => (
                  <li key={u} className="font-mono text-xs">
                    {u}
                  </li>
                ))}
              </ul>
            )}
          </div>
          <div>
            <h3 className="text-sm font-medium mb-2">Response Types</h3>
            <div className="flex flex-wrap gap-1" data-testid="app-response-types">
              {responseTypes.length === 0 ? (
                <span className="text-sm text-muted-foreground">— none —</span>
              ) : (
                responseTypes.map((t) => (
                  <Badge key={t} variant="outline">
                    {t}
                  </Badge>
                ))
              )}
            </div>
          </div>
          <div>
            <h3 className="text-sm font-medium mb-2">Resource Prefix</h3>
            {a.resourcePrefix ? (
              <span className="font-mono text-xs" data-testid="app-resource-prefix">
                {a.resourcePrefix}
              </span>
            ) : (
              <span className="text-sm text-muted-foreground">— none —</span>
            )}
          </div>
          <AppRenameForm
            name={a.name ?? ''}
            saving={updateMutation.isLoading}
            unavailableReason={updateUnavailable}
            onSave={(name) => {
              if (!updateUnavailable) updateMutation.mutate(name);
            }}
          />
          {a.createdAt && (
            <div className="text-xs text-muted-foreground">
              Created {new Date(a.createdAt).toLocaleString()}
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
