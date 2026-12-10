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
