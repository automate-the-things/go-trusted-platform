<script lang="ts">
  // BMC view (row #2039): a device profile's baseboard management controller,
  // its power state and actions, boot device, virtual media, sensors, system info, provisioning
  // and web certificate.
  import { getBMCBinding } from '../lib/wails';

  type PowerAction = 'PowerOn' | 'PowerOff' | 'PowerReset' | 'PowerCycle';

  const actions: Array<{ label: string; call: PowerAction }> = [
    { label: 'Power On', call: 'PowerOn' },
    { label: 'Power Off', call: 'PowerOff' },
    { label: 'Reset', call: 'PowerReset' },
    { label: 'Cycle', call: 'PowerCycle' },
  ];

  let profileInput = $state('');
  let profileID = $state<number | null>(null);
  let powerState = $state<string | null>(null);
  let bootDevice = $state<string | null>(null);
  let nextBootDevice = $state('BMC_BOOT_DEVICE_PXE');
  let bootPersistent = $state(false);
  let busy = $state(false);
  let virtualMedia = $state<string | null>(null);
  let isoURL = $state('');

  type Sensor = { name: string; reading: string; status: string };
  let sensors = $state<Sensor[] | null>(null);

  type SystemInfo = {
    manufacturer: string;
    product: string;
    serialNumber: string;
    firmwareVersion: string;
    biosVersion: string;
  };
  let systemInfo = $state<SystemInfo | null>(null);

  // field reads a string field of a protojson response; protojson omits
  // empty strings, which render as a dash.
  function field(resp: Record<string, unknown> | undefined, key: string): string {
    const v = resp?.[key];
    return typeof v === 'string' && v !== '' ? v : '-';
  }

  function toSystemInfo(resp: Record<string, unknown> | undefined): SystemInfo {
    return {
      manufacturer: field(resp, 'manufacturer'),
      product: field(resp, 'product'),
      serialNumber: field(resp, 'serialNumber'),
      firmwareVersion: field(resp, 'firmwareVersion'),
      biosVersion: field(resp, 'biosVersion'),
    };
  }

  async function readSystemInfo(id: number) {
    try {
      systemInfo = toSystemInfo(await getBMCBinding().GetSystemInfo(id));
    } catch (e) {
      systemInfo = null;
      error = message(e);
    }
  }

  type Provisioning = { status: string; message: string };
  let provisioning = $state<Provisioning | null>(null);
  let provisionID = $state<string | null>(null);
  let installerURL = $state('');

  // toProvisioning renders a ProvisionStatus response: BMC_PROVISIONING_STATUS_INSTALLING
  // becomes INSTALLING; protojson omits an unspecified status.
  function toProvisioning(resp: Record<string, unknown> | undefined): Provisioning {
    const s = field(resp, 'status');
    return {
      status: (s === '-' ? 'BMC_PROVISIONING_STATUS_UNSPECIFIED' : s).replace(
        /^BMC_PROVISIONING_STATUS_/,
        '',
      ),
      message: field(resp, 'message'),
    };
  }

  async function readProvisioning(id: number) {
    try {
      provisioning = toProvisioning(await getBMCBinding().ProvisionStatus(id));
    } catch (e) {
      provisioning = null;
      error = message(e);
    }
  }

  // provision asks before it starts an install, which reimages the host; an
  // empty installer URL leaves the image to the server's configured default.
  function provision() {
    if (profileID === null) return;
    const id = profileID;
    const url = installerURL.trim();
    const source = url === '' ? 'the server default' : url;
    ask(`Provision profile ${id} from ${source}? This reimages the host.`, () =>
      startProvision(id, url),
    );
  }

  async function startProvision(profile: number, url: string) {
    error = null;
    busy = true;
    try {
      const resp = await getBMCBinding().Provision(profile, url);
      const id = field(resp, 'provisionId');
      provisionID = id === '-' ? null : id;
      await readProvisioning(profile);
    } catch (e) {
      error = message(e);
    } finally {
      busy = false;
    }
  }

  type WebCertificate = {
    subject: string;
    issuer: string;
    serialNumber: string;
    notAfter: string;
    daysRemaining: string;
    sans: string;
    fingerprint: string;
  };
  let webCertificate = $state<WebCertificate | null>(null);

  // toWebCertificate renders a GetWebCertificate response; protojson omits a
  // zero days_remaining and an empty SAN list, both shown as a dash.
  function toWebCertificate(resp: Record<string, unknown> | undefined): WebCertificate {
    const days = resp?.['daysRemaining'];
    const sans = resp?.['subjectAlternativeNames'];
    return {
      subject: field(resp, 'subject'),
      issuer: field(resp, 'issuer'),
      serialNumber: field(resp, 'serialNumber'),
      notAfter: field(resp, 'notAfter'),
      daysRemaining: typeof days === 'number' ? String(days) : '-',
      sans: Array.isArray(sans) && sans.length > 0 ? sans.join(', ') : '-',
      fingerprint: field(resp, 'fingerprint'),
    };
  }

  async function readWebCertificate(id: number) {
    try {
      webCertificate = toWebCertificate(await getBMCBinding().GetWebCertificate(id));
    } catch (e) {
      webCertificate = null;
      error = message(e);
    }
  }

  const bootDevices: Array<{ label: string; value: string }> = [
    { label: 'Network (PXE)', value: 'BMC_BOOT_DEVICE_PXE' },
    { label: 'Disk', value: 'BMC_BOOT_DEVICE_DISK' },
    { label: 'CD-ROM', value: 'BMC_BOOT_DEVICE_CDROM' },
    { label: 'Virtual media', value: 'BMC_BOOT_DEVICE_VIRTUAL_MEDIA' },
    { label: 'No override', value: 'BMC_BOOT_DEVICE_NONE' },
  ];

  // shortDevice turns BMC_BOOT_DEVICE_PXE into PXE.
  function shortDevice(value: unknown): string {
    const s = typeof value === 'string' && value !== '' ? value : 'BMC_BOOT_DEVICE_UNSPECIFIED';
    return s.replace(/^BMC_BOOT_DEVICE_/, '');
  }
  let error = $state<string | null>(null);

  // shortState turns BMC_POWER_STATE_ON into ON.
  function shortState(value: unknown): string {
    const s = typeof value === 'string' && value !== '' ? value : 'BMC_POWER_STATE_UNSPECIFIED';
    return s.replace(/^BMC_POWER_STATE_/, '');
  }

  function message(e: unknown): string {
    return e instanceof Error ? e.message : String(e);
  }

  async function load() {
    error = null;
    const trimmed = profileInput.trim();
    if (!/^[1-9][0-9]*$/.test(trimmed)) {
      error = 'Profile ID must be a positive integer';
      return;
    }
    const id = Number(trimmed);
    busy = true;
    try {
      const resp = await getBMCBinding().PowerStatus(id);
      profileID = id;
      powerState = shortState(resp?.state);
    } catch (e) {
      profileID = null;
      powerState = null;
      bootDevice = null;
      virtualMedia = null;
      sensors = null;
      systemInfo = null;
      provisioning = null;
      provisionID = null;
      webCertificate = null;
      error = message(e);
      busy = false;
      return;
    }
    try {
      const boot = await getBMCBinding().GetBootDevice(id);
      bootDevice = shortDevice(boot?.device);
    } catch (e) {
      bootDevice = null;
      error = message(e);
    }
    await readVirtualMedia(id);
    await readSensors(id);
    await readSystemInfo(id);
    await readProvisioning(id);
    await readWebCertificate(id);
    busy = false;
  }

  // describeMedia renders a VirtualMediaStatus response; protojson omits
  // mounted when it is false.
  function describeMedia(resp: Record<string, unknown> | undefined): string {
    if (resp?.mounted !== true) return 'Not mounted';
    const url = typeof resp.imageUrl === 'string' ? resp.imageUrl : '';
    const type = typeof resp.mediaType === 'string' && resp.mediaType !== '' ? ` (${resp.mediaType})` : '';
    return `${url}${type}`;
  }

  async function readVirtualMedia(id: number) {
    try {
      virtualMedia = describeMedia(await getBMCBinding().VirtualMediaStatus(id));
    } catch (e) {
      virtualMedia = null;
      error = message(e);
    }
  }

  function toSensors(resp: Record<string, unknown> | undefined): Sensor[] {
    const list = Array.isArray(resp?.sensors) ? (resp.sensors as Array<Record<string, unknown>>) : [];
    return list.map((s) => ({
      name: typeof s.name === 'string' ? s.name : '',
      reading: `${typeof s.value === 'number' ? s.value : 0} ${typeof s.units === 'string' ? s.units : ''}`.trim(),
      status: typeof s.status === 'string' ? s.status : '',
    }));
  }

  async function readSensors(id: number) {
    try {
      sensors = toSensors(await getBMCBinding().GetSensors(id));
    } catch (e) {
      sensors = null;
      error = message(e);
    }
  }

  async function refreshSensors() {
    if (profileID === null) return;
    error = null;
    busy = true;
    await readSensors(profileID);
    busy = false;
  }

  async function mount() {
    if (profileID === null) return;
    error = null;
    const url = isoURL.trim();
    if (url === '') {
      error = 'An ISO URL is required';
      return;
    }
    busy = true;
    try {
      await getBMCBinding().MountISO(profileID, url);
      await readVirtualMedia(profileID);
    } catch (e) {
      error = message(e);
    } finally {
      busy = false;
    }
  }

  function unmount() {
    if (profileID === null) return;
    const id = profileID;
    ask(`Unmount the virtual media of profile ${id}?`, () => startUnmount(id));
  }

  async function startUnmount(profile: number) {
    error = null;
    busy = true;
    try {
      await getBMCBinding().UnmountISO(profile);
      await readVirtualMedia(profile);
    } catch (e) {
      error = message(e);
    } finally {
      busy = false;
    }
  }

  async function setBootDevice() {
    if (profileID === null) return;
    error = null;
    busy = true;
    try {
      const resp = await getBMCBinding().SetBootDevice(profileID, nextBootDevice, bootPersistent);
      bootDevice = shortDevice(resp?.device);
    } catch (e) {
      error = message(e);
    } finally {
      busy = false;
    }
  }

  // A destructive action (it drops a running server, reimages it or pulls its
  // media) runs only after the operator confirms it.
  type Pending = { prompt: string; perform: () => Promise<unknown> };
  let pending = $state<Pending | null>(null);

  function ask(prompt: string, perform: () => Promise<unknown>) {
    error = null;
    pending = { prompt, perform };
  }

  function confirmPending() {
    const p = pending;
    pending = null;
    if (p) {
      return p.perform();
    }
  }

  function cancelPending() {
    pending = null;
  }

  // power runs Power On at once and asks before Power Off, Reset and Cycle.
  function power(action: { label: string; call: PowerAction }) {
    if (profileID === null) return;
    const id = profileID;
    if (action.call === 'PowerOn') {
      return run(action.call, id);
    }
    ask(`${action.label} the server of profile ${id}?`, () => run(action.call, id));
  }

  async function run(call: PowerAction, profile: number) {
    error = null;
    busy = true;
    try {
      const resp = await getBMCBinding()[call](profile);
      powerState = shortState(resp?.currentState);
    } catch (e) {
      error = message(e);
    } finally {
      busy = false;
    }
  }
</script>

<section class="bmc">
  <h2>BMC</h2>

  <form class="profile" onsubmit={(e) => { e.preventDefault(); load(); }}>
    <label for="bmc-profile-id">Profile ID</label>
    <input id="bmc-profile-id" type="text" inputmode="numeric" bind:value={profileInput} />
    <button type="submit" disabled={busy}>Load</button>
  </form>

  {#if error}
    <p class="error" role="alert">{error}</p>
  {/if}

  {#if pending}
    <div class="confirm" role="alertdialog" aria-label="Confirm" aria-describedby="bmc-confirm-prompt">
      <span id="bmc-confirm-prompt">{pending.prompt}</span>
      <div class="actions">
        <button class="primary" disabled={busy} onclick={confirmPending}>Confirm</button>
        <button onclick={cancelPending}>Cancel</button>
      </div>
    </div>
  {/if}

  <div class="card">
    <h3>Power</h3>
    <p>State: <strong>{powerState ?? '-'}</strong></p>
    <div class="actions">
      {#each actions as action (action.call)}
        <button disabled={busy || profileID === null} onclick={() => power(action)}>
          {action.label}
        </button>
      {/each}
    </div>
  </div>

  <div class="card">
    <h3>Boot device</h3>
    <p>Current: <strong data-testid="bmc-boot-device">{bootDevice ?? '-'}</strong></p>
    <div class="actions">
      <label for="bmc-next-boot-device">Next boot device</label>
      <select id="bmc-next-boot-device" bind:value={nextBootDevice}>
        {#each bootDevices as device (device.value)}
          <option value={device.value}>{device.label}</option>
        {/each}
      </select>
      <label>
        <input type="checkbox" bind:checked={bootPersistent} />
        Persistent
      </label>
      <button disabled={busy || profileID === null} onclick={setBootDevice}>Set boot device</button>
    </div>
  </div>

  <div class="card">
    <h3>Virtual media</h3>
    <p>Media: <strong data-testid="bmc-virtual-media">{virtualMedia ?? '-'}</strong></p>
    <div class="actions">
      <label for="bmc-iso-url">ISO URL</label>
      <input id="bmc-iso-url" type="url" bind:value={isoURL} />
      <button disabled={busy || profileID === null} onclick={mount}>Mount</button>
      <button disabled={busy || profileID === null} onclick={unmount}>Unmount</button>
    </div>
  </div>

  <div class="card">
    <h3>Sensors</h3>
    {#if sensors !== null && sensors.length === 0}
      <p>No sensor readings</p>
    {:else if sensors !== null}
      <table>
        <thead>
          <tr><th>Sensor</th><th>Reading</th><th>Status</th></tr>
        </thead>
        <tbody>
          {#each sensors as sensor, i (i)}
            <tr><td>{sensor.name}</td><td>{sensor.reading}</td><td>{sensor.status}</td></tr>
          {/each}
        </tbody>
      </table>
    {/if}
    <button disabled={busy || profileID === null} onclick={refreshSensors}>Refresh sensors</button>
  </div>

  <div class="card">
    <h3>System info</h3>
    {#if systemInfo !== null}
      <dl class="info">
        <dt>Manufacturer</dt><dd>{systemInfo.manufacturer}</dd>
        <dt>Product</dt><dd>{systemInfo.product}</dd>
        <dt>Serial number</dt><dd data-testid="bmc-system-serial">{systemInfo.serialNumber}</dd>
        <dt>Firmware</dt><dd>{systemInfo.firmwareVersion}</dd>
        <dt>BIOS</dt><dd>{systemInfo.biosVersion}</dd>
      </dl>
    {:else}
      <p>-</p>
    {/if}
  </div>

  <div class="card">
    <h3>Provisioning</h3>
    <p>Status: <strong data-testid="bmc-provision-status">{provisioning?.status ?? '-'}</strong></p>
    {#if provisioning !== null && provisioning.message !== '-'}
      <p>{provisioning.message}</p>
    {/if}
    {#if provisionID !== null}
      <p>Provision ID: <code data-testid="bmc-provision-id">{provisionID}</code></p>
    {/if}
    <div class="actions">
      <label for="bmc-installer-url">Installer ISO URL</label>
      <input id="bmc-installer-url" type="url" bind:value={installerURL} placeholder="server default" />
      <button disabled={busy || profileID === null} onclick={provision}>Provision</button>
    </div>
  </div>

  <div class="card">
    <h3>Web certificate</h3>
    {#if webCertificate !== null}
      <dl class="info">
        <dt>Subject</dt><dd>{webCertificate.subject}</dd>
        <dt>Issuer</dt><dd>{webCertificate.issuer}</dd>
        <dt>Serial number</dt><dd>{webCertificate.serialNumber}</dd>
        <dt>Expires</dt><dd>{webCertificate.notAfter}</dd>
        <dt>Days remaining</dt><dd data-testid="bmc-cert-days">{webCertificate.daysRemaining}</dd>
        <dt>Names</dt><dd data-testid="bmc-cert-sans">{webCertificate.sans}</dd>
        <dt>Fingerprint</dt><dd><code>{webCertificate.fingerprint}</code></dd>
      </dl>
    {:else}
      <p>-</p>
    {/if}
  </div>
</section>

<style>
  .bmc {
    padding: 1rem;
  }
  .profile {
    display: flex;
    gap: 0.5rem;
    align-items: center;
    margin-bottom: 1rem;
  }
  .card {
    border: 1px solid var(--border, #ccc);
    border-radius: 6px;
    padding: 1rem;
  }
  .card + .card {
    margin-top: 1rem;
  }
  .actions {
    display: flex;
    gap: 0.5rem;
  }
  .info {
    display: grid;
    grid-template-columns: max-content 1fr;
    gap: 0.25rem 1rem;
  }
  .error {
    color: var(--danger, #c00);
  }
  .confirm {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 12px;
    padding: 12px 16px;
    margin-bottom: 16px;
    border: 1px solid var(--danger, #c00);
    border-radius: 8px;
  }
</style>
