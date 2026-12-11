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
        InvitationBinding: InvitationBindingInterface;
        EABBinding: EABBindingInterface;
        RegistryBinding: RegistryBindingInterface;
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

export function getInvitationBinding(): InvitationBindingInterface {
  return window.go.main.InvitationBinding;
}

export function getEABBinding(): EABBindingInterface {
  return window.go.main.EABBinding;
}

export function getRegistryBinding(): RegistryBindingInterface {
  return window.go.main.RegistryBinding;
}

export function isWailsReady(): boolean {
  return typeof window !== 'undefined' && typeof window.go !== 'undefined';
}
