"use client";

import * as React from "react";
import { use } from "react";
import { usePathname, useRouter } from "next/navigation";
import { resolveDynamicId } from "@/utils/dynamic-route";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Separator } from "@/components/ui/separator";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { KeyOperations } from "@/components/features/kms/key-operations";
import { useKMS, useApi, useMutation, useToast } from "@/hooks";
import { useCapabilities } from "@/hooks/use-capabilities";
import { Gated } from "@/components/features/capabilities/gated";
import { NotEnabled } from "@/components/features/capabilities/not-enabled";
import type { KeyDetail } from "@/types/security";

// Key as the KMS REST endpoint emits it: camelCase or snake_case names,
// timestamps as strings or epoch seconds (#445).
interface KeyWire {
  keyId?: string;
  key_id?: string;
  algorithm?: string;
  name?: string;
  status?: string;
  createdAt?: string | number;
  created_at?: string | number;
  version?: number;
  tags?: Record<string, string>;
}

interface KeyResponseWire extends KeyWire {
  key?: KeyWire;
  metadata?: KeyWire;
}
import { ArrowLeft, Loader2, AlertCircle, RefreshCw, Ban, CheckCircle, Trash2 } from "lucide-react";

// KeyManagementService.UpdateKeyStatus as the capabilities listing names it.
const KEY_STATUS_OP = "PUT /api/v1/kms/keys/{name}/status";
// KeyManagementService.GetKeyVersions as the capabilities listing names it.
const KEY_VERSIONS_OP = "GET /api/v1/kms/keys/{name}/versions";

/**
 * Key Detail Page
 *
 * Features:
 * - View complete key details
 * - Display key versions
 * - View usage history
 * - Test key operations (encrypt/decrypt, sign/verify)
 * - Rotate, disable, or schedule deletion
 */
export default function KeyDetailPage({ params }: { params: Promise<{ id: string }> }) {
  const resolved = use(params);
  const pathname = usePathname();
  const id = resolveDynamicId(resolved, pathname, "kms");
  const router = useRouter();
  const kms = useKMS();
  const { toast } = useToast();

  // #2033 slice 6: read the key only when the server offers the key read;
  // Rotate and Delete follow their own ops.
  const { loading: capsLoading, capability } = useCapabilities();
  const readCap = capability("GET /api/v1/kms/keys/{name}");

  const { data: response, isLoading: loading, error, refetch } = useApi(
    () => kms.getKey(id),
    [id],
    { enabled: !capsLoading && readCap.enabled }
  );

  // #2057: KeyManagementService.GetKeyVersions, gated on its own op.
  const versionsCap = capability(KEY_VERSIONS_OP);
  const versionsEnabled = !capsLoading && readCap.enabled && versionsCap.enabled;
  const {
    data: versionsResponse,
    isLoading: versionsLoading,
    error: versionsError,
    refetch: refetchVersions,
  } = useApi(() => kms.getKeyVersions({ keyId: id }), [id], { enabled: versionsEnabled });
  const versions = versionsResponse?.versions ?? [];

  // Transform server response to UI KeyDetail. The platform KMS REST
  // handler returns the key record directly (snake_case) so the older
  // {key, metadata} envelope expected here was always missing. Read
  // both shapes and tolerate ISO-string timestamps.
  const keyDetail = React.useMemo<KeyDetail | null>(() => {
    if (!response) return null;

    // Reads the REST wire shape, which differs from the SDK/proto declaration — #445; typed once that contract is decided.
    const r = response as unknown as KeyResponseWire;
    const key: KeyWire = r.key ?? r;
    const metadata: KeyWire = r.metadata ?? key ?? {};
    const keyId: string = key.keyId ?? key.key_id ?? '';
    const algorithm: string = key.algorithm ?? '';
    const toIso = (v: unknown): string => {
      if (!v) return new Date().toISOString();
      if (typeof v === 'number') return new Date(v * 1000).toISOString();
      const s = String(v);
      if (s.startsWith('0001-')) return new Date().toISOString();
      return s;
    };
    const createdRaw = metadata.createdAt ?? metadata.created_at ?? key.createdAt ?? key.created_at;
    const status: string = String(key.status ?? metadata.status ?? '').toUpperCase();
    return {
      id: keyId,
      name: metadata.name || key.name || keyId,
      algorithm: algorithm as KeyDetail["algorithm"],
      type: algorithm.includes('AES') || algorithm.includes('HMAC') ? 'symmetric' as const : 'asymmetric' as const,
      status: (status === 'ENABLED' ? 'active' : status === 'DISABLED' ? 'disabled' : 'active') as 'active' | 'disabled' | 'pending_deletion',
      createdAt: toIso(createdRaw),
      rotationCount: 0,
      // The Key Versions card reads GetKeyVersions itself (#2057).
      versions: [],
      usageHistory: [],
      metadata: metadata.tags || {},
    };
  }, [response]);

  const deleteMutation = useMutation(
    (keyId: string) => kms.deleteKey({ keyId }),
    {
      onSuccess: () => {
        toast({
          title: "Success",
          description: "Key deleted successfully",
        });
        router.push("/kms");
      },
      onError: (error) => {
        toast({
          title: "Error",
          description: error.message,
          variant: "destructive",
        });
      },
    }
  );

  // KeyManagementService.UpdateKeyStatus, PUT /keys/{name}/status (#2057).
  const statusMutation = useMutation(
    (status: "ENABLED" | "DISABLED") => kms.updateKeyStatus({ keyId: id, status }),
    {
      onSuccess: (_data, status) => {
        toast({
          title: "Success",
          description: status === "DISABLED" ? "Key disabled successfully" : "Key enabled successfully",
        });
        refetch();
        if (versionsEnabled) {
          refetchVersions();
        }
      },
      onError: (error) => {
        toast({
          title: "Error",
          description: error.message,
          variant: "destructive",
        });
      },
    }
  );

  const handleRotate = async () => {
    if (!keyDetail || !confirm(`Rotate key "${keyDetail.name}"? This will create a new version.`)) {
      return;
    }

    toast({
      title: "Info",
      description: "Key rotation is not currently supported via the SDK. Please use the API directly.",
    });
  };

  const handleDelete = async () => {
    if (!keyDetail || !confirm(`Delete key "${keyDetail.name}"? This cannot be undone.`)) {
      return;
    }

    deleteMutation.mutate(id);
  };

  const handleDisable = async () => {
    if (!keyDetail || !confirm(`Disable key "${keyDetail.name}"? This will prevent its use.`)) {
      return;
    }

    statusMutation.mutate("DISABLED");
  };

  const handleEnable = async () => {
    if (!keyDetail || !confirm(`Enable key "${keyDetail.name}"? This allows its use again.`)) {
      return;
    }

    statusMutation.mutate("ENABLED");
  };

  const handleEncrypt = async (plaintext: string): Promise<string> => {
    try {
      const result = await kms.encrypt({ keyId: id, plaintext });
      return result.data?.ciphertext || "";
    } catch (err) {
      const error = err as Error;
      throw new Error(error.message);
    }
  };

  const handleDecrypt = async (ciphertext: string): Promise<string> => {
    try {
      const result = await kms.decrypt({ keyId: id, ciphertext });
      return result.data?.plaintext || "";
    } catch (err) {
      const error = err as Error;
      throw new Error(error.message);
    }
  };

  const handleSign = async (data: string): Promise<string> => {
    try {
      const result = await kms.sign({ keyId: id, message: data });
      return result.data?.signature || "";
    } catch (err) {
      const error = err as Error;
      throw new Error(error.message);
    }
  };

  const handleVerify = async (data: string, signature: string): Promise<boolean> => {
    try {
      const result = await kms.verify({ keyId: id, message: data, signature });
      return result.data?.valid || false;
    } catch (err) {
      const error = err as Error;
      throw new Error(error.message);
    }
  };

  if (!capsLoading && !readCap.enabled) {
    return <NotEnabled testId="kms-key-not-enabled" title="Key details" reason={readCap.reason} />;
  }

  if (capsLoading || loading) {
    return (
      <div className="flex items-center justify-center min-h-[400px]">
        <Loader2 className="h-8 w-8 animate-spin text-muted-foreground" />
      </div>
    );
  }

  if (error) {
    return (
      <div className="flex flex-col items-center justify-center min-h-[400px] gap-4">
        <AlertCircle className="h-12 w-12 text-destructive" />
        <div className="text-center">
          <p className="font-medium text-destructive">Error loading key</p>
          <p className="text-sm text-muted-foreground">{error.message}</p>
        </div>
        <Button variant="outline" onClick={() => router.push("/kms")}>
          <ArrowLeft className="mr-2 h-4 w-4" />
          Back to Keys
        </Button>
      </div>
    );
  }

  if (!keyDetail) {
    return (
      <div className="flex flex-col items-center justify-center min-h-[400px] gap-4">
        <p className="text-muted-foreground">Key not found</p>
        <Button variant="outline" onClick={() => router.push("/kms")}>
          <ArrowLeft className="mr-2 h-4 w-4" />
          Back to Keys
        </Button>
      </div>
    );
  }

  return (
    <div className="flex flex-col gap-6">
      {/* Header */}
      <div className="flex items-start justify-between">
        <div className="flex items-center gap-4">
          <Button variant="ghost" size="icon" onClick={() => router.push("/kms")}>
            <ArrowLeft className="h-5 w-5" />
          </Button>
          <div>
            <h1 className="text-3xl font-bold tracking-tight">{keyDetail.name}</h1>
            <p className="text-muted-foreground">View and test key operations</p>
          </div>
        </div>
        <div className="flex gap-2">
          {keyDetail.status === "active" && (
            <>
              <Gated op="POST /api/v1/kms/keys/{name}/rotate">
                <Button variant="outline" size="sm" onClick={handleRotate}>
                  <RefreshCw className="mr-2 h-4 w-4" />
                  Rotate
                </Button>
              </Gated>
              <Gated op="DELETE /api/v1/kms/keys/{name}">
                <Button variant="outline" size="sm" onClick={handleDelete}>
                  <Trash2 className="mr-2 h-4 w-4" />
                  Delete
                </Button>
              </Gated>
              <Gated op={KEY_STATUS_OP}>
                <Button variant="outline" size="sm" onClick={handleDisable} disabled={statusMutation.isLoading}>
                  <Ban className="mr-2 h-4 w-4" />
                  Disable
                </Button>
              </Gated>
            </>
          )}
          {keyDetail.status === "disabled" && (
            <Gated op={KEY_STATUS_OP}>
              <Button variant="outline" size="sm" onClick={handleEnable} disabled={statusMutation.isLoading}>
                <CheckCircle className="mr-2 h-4 w-4" />
                Enable
              </Button>
            </Gated>
          )}
        </div>
      </div>

      {/* Key Information */}
      <Card>
        <CardHeader>
          <CardTitle>Key Information</CardTitle>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="grid grid-cols-2 gap-4">
            <div>
              <div className="text-sm font-medium text-muted-foreground">ID</div>
              <code className="mt-1 text-xs bg-muted px-2 py-1 rounded">{keyDetail.id}</code>
            </div>
            <div>
              <div className="text-sm font-medium text-muted-foreground">Algorithm</div>
              <Badge variant="outline" className="mt-1 font-mono">
                {keyDetail.algorithm}
              </Badge>
            </div>
            <div>
              <div className="text-sm font-medium text-muted-foreground">Type</div>
              <Badge variant="secondary" className="mt-1 capitalize">
                {keyDetail.type}
              </Badge>
            </div>
            <div>
              <div className="text-sm font-medium text-muted-foreground">Status</div>
              <Badge
                variant={
                  keyDetail.status === "active"
                    ? "default"
                    : keyDetail.status === "disabled"
                    ? "secondary"
                    : "destructive"
                }
                className="mt-1"
              >
                {keyDetail.status === "pending_deletion" ? "Pending Deletion" : keyDetail.status}
              </Badge>
            </div>
            <div>
              <div className="text-sm font-medium text-muted-foreground">Created At</div>
              <div className="mt-1 text-sm">
                {new Date(keyDetail.createdAt).toLocaleString()}
              </div>
            </div>
            <div>
              <div className="text-sm font-medium text-muted-foreground">Rotation Count</div>
              <div className="mt-1 text-sm">{keyDetail.rotationCount}</div>
            </div>
          </div>

          {/* Metadata */}
          {keyDetail.metadata && Object.keys(keyDetail.metadata).length > 0 && (
            <>
              <Separator />
              <div>
                <div className="text-sm font-medium text-muted-foreground mb-2">Metadata</div>
                <div className="space-y-1">
                  {Object.entries(keyDetail.metadata).map(([key, value]) => (
                    <div key={key} className="flex items-center justify-between p-2 bg-muted rounded text-sm">
                      <span className="font-medium">{key}:</span>
                      <span>{String(value)}</span>
                    </div>
                  ))}
                </div>
              </div>
            </>
          )}
        </CardContent>
      </Card>

      {/* Key Versions */}
      {versionsCap.enabled ? (
        <Card>
          <CardHeader>
            <CardTitle>Key Versions</CardTitle>
            <CardDescription>Every version of this key the server holds</CardDescription>
          </CardHeader>
          <CardContent>
            {versionsError ? (
              <p className="text-sm text-destructive">Error loading key versions: {versionsError.message}</p>
            ) : versionsLoading && versions.length === 0 ? (
              <Loader2 className="h-5 w-5 animate-spin text-muted-foreground" />
            ) : (
              <div className="rounded-md border">
                <Table data-testid="kms-key-versions">
                  <TableHeader>
                    <TableRow>
                      <TableHead>Version</TableHead>
                      <TableHead>Algorithm</TableHead>
                      <TableHead>Status</TableHead>
                      <TableHead>Created At</TableHead>
                      <TableHead>Disabled At</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {versions.map((v) => (
                      <TableRow key={v.version} data-testid={`kms-key-version-${v.version}`}>
                        <TableCell className="font-medium">{v.version}</TableCell>
                        <TableCell className="font-mono text-sm">{v.algorithm}</TableCell>
                        <TableCell>
                          <Badge variant={v.status === "ENABLED" ? "default" : "secondary"}>{v.status}</Badge>
                        </TableCell>
                        <TableCell className="text-sm">
                          {v.createdAt ? new Date(v.createdAt * 1000).toLocaleString() : "—"}
                        </TableCell>
                        <TableCell className="text-sm">
                          {v.disabledAt ? new Date(v.disabledAt * 1000).toLocaleString() : "—"}
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </div>
            )}
          </CardContent>
        </Card>
      ) : (
        <NotEnabled testId="kms-key-versions-not-enabled" title="Key versions" reason={versionsCap.reason} />
      )}

      {/* Usage History */}
      {keyDetail.usageHistory.length > 0 && (
        <Card>
          <CardHeader>
            <CardTitle>Recent Usage</CardTitle>
            <CardDescription>Key operation history</CardDescription>
          </CardHeader>
          <CardContent>
            <div className="rounded-md border">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Timestamp</TableHead>
                    <TableHead>Operation</TableHead>
                    <TableHead>User</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {keyDetail.usageHistory.slice(0, 10).map((entry, idx) => (
                    <TableRow key={idx}>
                      <TableCell className="text-sm">
                        {new Date(entry.timestamp).toLocaleString()}
                      </TableCell>
                      <TableCell>
                        <Badge variant="outline" className="capitalize">
                          {entry.operation}
                        </Badge>
                      </TableCell>
                      <TableCell className="text-sm">{entry.user}</TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
          </CardContent>
        </Card>
      )}

      {/* Key Operations Test Panel */}
      <KeyOperations
        keyItem={keyDetail}
        onEncrypt={handleEncrypt}
        onDecrypt={handleDecrypt}
        onSign={handleSign}
        onVerify={handleVerify}
      />
    </div>
  );
}
