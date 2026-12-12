/** Type-safe wrapper around Wails Go bindings */

interface ConnectionBindingInterface {
  Connect(protocol: string, address: string, tlsOpts: Record<string, string>): Promise<void>;
  Disconnect(): Promise<void>;
  IsConnected(): Promise<boolean>;
  GetVersion(): Promise<Record<string, string>>;
}

interface DaemonBindingInterface {
  GetVersion(): Promise<Record<string, unknown>>;
  GetStatus(): Promise<Record<string, unknown>>;
  GetHealth(detailed: boolean): Promise<Record<string, unknown>>;
  ListServices(): Promise<Array<Record<string, unknown>>>;
  StartService(name: string): Promise<void>;
  StopService(name: string): Promise<void>;
  RestartService(name: string): Promise<void>;
  GetServiceStatus(name: string): Promise<Record<string, unknown>>;
}

// TenantBindingInterface mirrors cmd/platformctl/bindings_tenant.go; each
// method answers the protojson (camelCase) form of its response message.
export interface TenantBindingInterface {
  ListTenants(limit: number, offset: number): Promise<Record<string, unknown>>;
  CreateTenant(name: string, displayName: string): Promise<Record<string, unknown>>;
  DeleteTenant(tenantId: string): Promise<Record<string, unknown>>;
  GetTenant(tenantId: string): Promise<Record<string, unknown>>;
  UpdateTenant(tenantId: string, displayName: string): Promise<Record<string, unknown>>;
}

export interface IAMBindingInterface {
  CheckPermission(
    tenantId: string,
    subjectId: string,
    action: string,
    resource: string,
  ): Promise<Record<string, unknown>>;
  VerifyToken(token: string): Promise<Record<string, unknown>>;
  CreateGroup(
    tenantId: string,
    groupId: string,
    name: string,
    description: string,
  ): Promise<Record<string, unknown>>;
  GetGroup(tenantId: string, groupId: string): Promise<Record<string, unknown>>;
  UpdateGroup(
    tenantId: string,
    groupId: string,
    name: string,
    description: string,
  ): Promise<Record<string, unknown>>;
  AddGroupMember(tenantId: string, groupId: string, userId: string): Promise<Record<string, unknown>>;
  RemoveGroupMember(
    tenantId: string,
    groupId: string,
    userId: string,
  ): Promise<Record<string, unknown>>;
}

/** BMCBinding: a device profile's baseboard management controller (row #2039). */
export interface BMCBindingInterface {
  PowerOn(profileID: number): Promise<Record<string, unknown>>;
  PowerOff(profileID: number): Promise<Record<string, unknown>>;
  PowerReset(profileID: number): Promise<Record<string, unknown>>;
  PowerCycle(profileID: number): Promise<Record<string, unknown>>;
  PowerStatus(profileID: number): Promise<Record<string, unknown>>;
  GetBootDevice(profileID: number): Promise<Record<string, unknown>>;
  SetBootDevice(
    profileID: number,
    device: string,
    persistent: boolean,
  ): Promise<Record<string, unknown>>;
  MountISO(profileID: number, isoURL: string): Promise<Record<string, unknown>>;
  UnmountISO(profileID: number): Promise<Record<string, unknown>>;
  VirtualMediaStatus(profileID: number): Promise<Record<string, unknown>>;
  GetSensors(profileID: number): Promise<Record<string, unknown>>;
  GetSystemInfo(profileID: number): Promise<Record<string, unknown>>;
  Provision(profileID: number, isoURL: string): Promise<Record<string, unknown>>;
  ProvisionStatus(profileID: number): Promise<Record<string, unknown>>;
  GetWebCertificate(profileID: number): Promise<Record<string, unknown>>;
}

/** Protobuf timestamp as encoding/json writes it. */
export interface ProtoTimestamp {
  seconds?: number;
  nanos?: number;
}

/** platform.v1.EABCredential as the Go EABBinding returns it (snake_case JSON). */
export interface EABCredential {
  id?: number;
  key_id?: string;
  hmac_key?: string;
  profile_id?: number;
  tenant_id?: string;
  status?: number;
  expires_at?: ProtoTimestamp;
  created_at?: ProtoTimestamp;
  used_at?: ProtoTimestamp;
}

export interface EABBindingInterface {
  ListCredentials(
    tenantID: string,
    activeOnly: boolean,
  ): Promise<{ credentials?: EABCredential[]; total?: number }>;
  GetCredential(id: number): Promise<EABCredential>;
  GetCredentialByKeyID(keyID: string): Promise<EABCredential>;
  CreateCredential(
    profileID: number,
    tenantID: string,
    expiresInSeconds: number,
    hmacKeyLength: number,
  ): Promise<EABCredential>;
  ValidateCredential(
    keyID: string,
    hmacKey: string,
  ): Promise<{ valid?: boolean; credential?: EABCredential; error_message?: string }>;
  RevokeCredential(id: number, revokerID: number): Promise<void>;
  DeleteCredential(id: number): Promise<void>;
  MarkCredentialUsed(id: number): Promise<void>;
  GetCredentialQRCode(id: number, size: number): Promise<string>;
  GetEnrollmentURL(id: number, path: string): Promise<string>;
  CleanupExpiredCredentials(tenantID: string): Promise<number>;
  Capabilities(): Promise<EABCapability[]>;
}

/** One EAB operation the server offers or refuses, with the reason. */
export interface EABCapability {
  op: string;
  enabled: boolean;
  reason?: string;
}

/** Tenant invitation operations (cmd/platformctl/bindings_invitation.go). */
interface InvitationBindingInterface {
  /** InvitationService.GetInvitation: resolves to { invitation: {...} }. */
  GetInvitation(invitationId: number): Promise<Record<string, unknown>>;
  /** InvitationService.GetInvitationByToken: resolves to { invitation: {...} }. */
  GetInvitationByToken(token: string): Promise<Record<string, unknown>>;
  /** InvitationService.AcceptInvitation: resolves to { invitation: {...} }. */
  AcceptInvitation(token: string, userId: number): Promise<Record<string, unknown>>;
}

/**
 * IDevIDBinding (cmd/platformctl/bindings_idevid.go). Responses are protojson
 * maps: a false bool is omitted, so `exists` is absent when the key is.
 */
export interface IDevIDBindingInterface {
  HasIDevID(): Promise<{ exists?: boolean }>;
  HasIAK(): Promise<{ exists?: boolean }>;
  GetDeviceAttributes(): Promise<{ attributes?: Record<string, string> }>;
  GenerateIAK(): Promise<Record<string, unknown>>;
  /** certificatePEM is the base64 of the PEM: Go decodes []byte from base64. */
  InstallIDevIDCertificate(certificatePEM: string): Promise<Record<string, unknown>>;
  // []byte fields travel as base64 strings, both ways.
  CreateIAKCSR(commonName: string): Promise<{ csrPem?: string }>;
  InstallIAKCertificate(certificatePEM: string): Promise<Record<string, unknown>>;
  DeleteIAKCertificate(): Promise<Record<string, unknown>>;
  CreateLDevID(commonName: string): Promise<Record<string, unknown>>;
  FlushTransientContexts(): Promise<{ flushedCount?: number }>;
  ActivateCredential(
    credentialBlob: string,
    secret: string,
  ): Promise<{ decryptedSecret?: string }>;
}

/** RegistryBinding (cmd/platformctl/bindings_registry.go): RegistryService ops. */
interface RegistryBindingInterface {
  List(repository: string, limit: number, offset: number): Promise<Record<string, unknown>>;
  Inspect(repository: string, reference: string, digest: string): Promise<Record<string, unknown>>;
  Delete(repository: string, reference: string, digest: string): Promise<Record<string, unknown>>;
  Status(): Promise<Record<string, unknown>>;
}

declare global {
  interface Window {
    go: {
      main: {
        ConnectionBinding: ConnectionBindingInterface;
        DaemonBinding: DaemonBindingInterface;
        BMCBinding: BMCBindingInterface;
        IDevIDBinding: IDevIDBindingInterface;
        InvitationBinding: InvitationBindingInterface;
        EABBinding: EABBindingInterface;
        RegistryBinding: RegistryBindingInterface;
        TenantBinding: TenantBindingInterface;
        IAMBinding: IAMBindingInterface;
      };
    };
  }
}

export function getConnectionBinding(): ConnectionBindingInterface {
  return window.go.main.ConnectionBinding;
}

export function getDaemonBinding(): DaemonBindingInterface {
  return window.go.main.DaemonBinding;
}

export function getBMCBinding(): BMCBindingInterface {
  return window.go.main.BMCBinding;
}

export function getIDevIDBinding(): IDevIDBindingInterface {
  return window.go.main.IDevIDBinding;
}

export function getInvitationBinding(): InvitationBindingInterface {
  return window.go.main.InvitationBinding;
}

export function getEABBinding(): EABBindingInterface {
  return window.go.main.EABBinding;
}

export function getRegistryBinding(): RegistryBindingInterface {
  return window.go.main.RegistryBinding;
}

export function getTenantBinding(): TenantBindingInterface {
  return window.go.main.TenantBinding;
}

export function getIAMBinding(): IAMBindingInterface {
  return window.go.main.IAMBinding;
}

export function isWailsReady(): boolean {
  return typeof window !== 'undefined' && typeof window.go !== 'undefined';
}
