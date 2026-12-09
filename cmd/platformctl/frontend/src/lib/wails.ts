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
        IDevIDBinding: IDevIDBindingInterface;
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

export function getIDevIDBinding(): IDevIDBindingInterface {
  return window.go.main.IDevIDBinding;
}

export function getRegistryBinding(): RegistryBindingInterface {
  return window.go.main.RegistryBinding;
}

export function isWailsReady(): boolean {
  return typeof window !== 'undefined' && typeof window.go !== 'undefined';
}
