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

export function getBMCBinding(): BMCBindingInterface {
  return window.go.main.BMCBinding;
}

export function getRegistryBinding(): RegistryBindingInterface {
  return window.go.main.RegistryBinding;
}

export function isWailsReady(): boolean {
  return typeof window !== 'undefined' && typeof window.go !== 'undefined';
}
