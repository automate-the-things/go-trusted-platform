# UI route audit: the console's calls, checked against the server

> **Status: REFERENCE** · Last verified: 2026-12-23 (routes, SDK methods and default configuration; the caller columns name files of another repository)

The web console lives in the trusted-platform-console repository. This page lists the REST paths and SDK methods the console calls and
says whether this repository's daemon serves each one.
[coverage-matrix.md](coverage-matrix.md) goes the other way: it maps every gRPC
operation to a page.

An area is mounted only when its backend server exists. Each area was checked
against `configs/platform/templates/single-node/default.yaml`; a row whose
backend is off in that file is marked `not-configured`.

## How to read this file

- **Caller**: the console file, relative to `web/src` in the console repository.
  `(d)` stands for `app/(dashboard)`. These files are not in this repository.
- **SDK**: the service file, `sdk/javascript/src/services/<area>-service.ts`.
  The SDK base URL is `/api` plus the base path of the service, for example
  `/v1/ca`.
- **Route**: the method and path the call sends. In table A the `/api/v1` prefix
  is left out.
- **Server**: `served` means the route is listed in
  `pkg/webservice/v1/testdata/routes.golden`, the routes the v1 router registers
  when every backend is wired (`TestRegisterRoutes_EveryRouteStillExists`). `-`
  means no route matches the method and path, so the call gets a 404 or 405.
- **Status**: `implemented`; `unimplemented` (no route); `stubbed` (the handler
  returns fixed data or echoes the request); `not-configured` (the backend is
  off in the default configuration).

## A. SDK service methods

| Method | Callers | SDK | Route | Server | Status |
|---|---|---|---|---|---|
| attestation.getManifest | (d)/attestation/[id]/attestation-detail-client.tsx | attestation | GET /api/v1/attestation/manifests/{id} | served | implemented |
| attestation.listManifests | (d)/attestation/page.tsx, eventlogs, manifests, quotes, verify | attestation | GET /attestation/manifests | served | implemented |
| attestation.buildManifest | (d)/attestation/page.tsx | attestation | POST /attestation/manifests/build | served | implemented |
| attestation.listDeviceReports | (d)/attestation/page.tsx, (d)/devices/page.tsx | attestation | GET /attestation/reports | served | implemented |
| attestation.getDeviceReport | components/features/attestation/device-report-card.tsx | attestation | GET /attestation/reports/{device_id} | served | implemented |
| attestation.refreshDeviceReport | device-report-card.tsx, components/features/devices/device-table.tsx | attestation | POST /attestation/reports/{id}/refresh | served | implemented |
| ca.listCertificates | (d)/ca/certificates/page.tsx, (d)/dashboard/page.tsx | ca | GET /ca/certificates | served | implemented |
| ca.getCertificate | (d)/ca/certificates/[id]/cert-detail-client.tsx | ca | GET /ca/certificates/{serial} | served | implemented |
| ca.issueCertificate | (d)/ca/certificates/page.tsx | ca | POST /ca/certificates | served | implemented |
| ca.revokeCertificate | certificates/page.tsx, cert-detail-client.tsx | ca | DELETE /ca/certificates/{serial} | served | implemented |
| ca.renewCertificate | certificates/page.tsx | ca | POST /ca/certificates/{serial}/renew | served | implemented |
| ca.downloadCertificatePEM | certificates/page.tsx | ca | GET /ca/certificates/{serial}/download | - | **unimplemented** |
| ca.getCRL | (d)/ca/crl/page.tsx | ca | GET /ca/crl | served | implemented |
| ca.getBundle | (d)/ca/bundle/page.tsx | ca | GET /ca/bundle | served | implemented |
| compute.listVMs | (d)/compute/vms/page.tsx, snapshots | compute | GET /compute/vms | served | implemented |
| compute.getVM | (d)/compute/vms/[id]/vm-detail-client.tsx | compute | GET /compute/vms/{id} | served | implemented |
| compute.createVM | components/features/compute/vm-form.tsx | compute | POST /compute/vms | served | implemented |
| compute.startVM | vm-detail-client.tsx, vm-table.tsx | compute | POST /compute/vms/{id}/start | served | implemented |
| compute.stopVM | vm-detail-client.tsx, vm-table.tsx | compute | POST /compute/vms/{id}/stop | served | implemented |
| compute.rebootVM | vm-detail-client.tsx, vm-table.tsx | compute | POST /compute/vms/{id}/reboot | served | implemented |
| compute.deleteVM | vm-detail-client.tsx, vm-table.tsx | compute | DELETE /compute/vms/{id} | served | implemented |
| compute.listSnapshots | (d)/compute/snapshots/page.tsx | compute | GET /compute/vms/{id}/snapshots | served | implemented |
| compute.deleteSnapshot | snapshots/page.tsx | compute | DELETE /compute/vms/{id}/snapshots/{sid} | served | implemented |
| compute.restoreSnapshot | snapshots/page.tsx | compute | POST /compute/vms/{id}/snapshots/{sid}/restore | served | implemented |
| compute.listContainers | (d)/compute/containers/page.tsx | compute | GET /compute/containers | served | implemented |
| compute.createContainer | components/features/compute/container-form.tsx | compute | POST /compute/containers | served | implemented |
| compute.startContainer | container-table.tsx | compute | POST /compute/containers/{id}/start | served | implemented |
| compute.stopContainer | container-table.tsx | compute | POST /compute/containers/{id}/stop | served | implemented |
| compute.deleteContainer | container-table.tsx | compute | DELETE /compute/containers/{id} | served | implemented |
| device.listDevices | (d)/devices/page.tsx, dashboard, features/devices/idevid-form.tsx | device | GET /devices | served | implemented |
| device.getDevice | (d)/devices/[id]/device-detail-client.tsx | device | GET /devices/{id} | served | implemented |
| device.createDevice | features/devices/device-form.tsx | device | POST /devices | served | implemented |
| device.deleteDevice | device-detail-client.tsx, device-table.tsx | device | DELETE /devices/{id} | served | implemented |
| device.enableDevice | hooks/use-device-toggle.ts | device | POST /devices/{id}/enable | served | implemented |
| device.disableDevice | hooks/use-device-toggle.ts | device | POST /devices/{id}/disable | served | implemented |
| device.recordAttestCert | features/attestation/attest-cert-card.tsx | device | POST /devices/{id}/attest-cert/record | served | implemented |
| device.listProfiles | (d)/devices/profiles/page.tsx | device | GET /device/profiles | served | implemented |
| device.createProfile | profiles/page.tsx, (d)/provisioning/sessions/[sessionId]/session-detail-client.tsx | device | POST /device/profiles | served | implemented |
| device.deleteProfile | profiles/page.tsx | device | DELETE /device/profiles/{id} | served | implemented |
| device.getTemplate | (d)/devices/templates/[id]/template-detail-client.tsx, create-profile-client.tsx | device | GET /device/templates/{id} | served | implemented |
| device.updateTemplate | (d)/devices/templates/[id]/edit/edit-template-client.tsx | device | PUT /device/templates/{id} | served | implemented |
| device.findConfigForDevice | components/features/devices/device-config-lookup.tsx | device | GET /device/profiles/find-config | served | implemented |
| device.assignProfileToDevice | components/features/devices/device-profile-assign-dialog.tsx | device | POST /device/profiles/{id}/assign | served | implemented |
| device.unassignProfileFromDevice | (d)/devices/profiles/page.tsx | device | POST /device/profiles/{id}/unassign | served | implemented |
| device.deleteTemplate | template-detail-client.tsx | device | DELETE /device/templates/{id} | served | implemented |
| device.createProfileFromTemplate | create-profile-client.tsx, session-detail-client.tsx | device | POST /device/templates/{id}/create-profile | served | implemented |
| device.getProvisioningSession | session-detail-client.tsx | device | GET /provisioning/sessions/{id} | served | implemented |
| device.fulfillProvisioningSession | session-detail-client.tsx | device | POST /provisioning/sessions/{id}/fulfill (absolute `/v1/provisioning/...`) | served | implemented |
| dns.listZones | (d)/networking/dns/page.tsx | dns | GET /dns/zones | served | implemented |
| dns.createZone | dns/page.tsx | dns | POST /dns/zones | served | implemented |
| dns.getZone | (d)/networking/dns/[zone]/dns-zone-detail-client.tsx | dns | GET /dns/zones/{zone} | served | implemented |
| dns.deleteZone | features/networking/dns-zone-table.tsx | dns | DELETE /dns/zones/{zone} | served | implemented |
| dns.addRecord | features/networking/dns-record-form.tsx | dns | POST /dns/zones/{zone}/records | served | implemented |
| dns.updateRecord | dns-record-form.tsx | dns | PUT /dns/zones/{zone}/records | served | implemented |
| dns.deleteRecord | dns-record-table.tsx | dns | DELETE /dns/zones/{zone}/records/{type}/{name} | served | implemented |
| gateway.getStatus | (d)/networking/gateway/page.tsx | gateway | GET /gateway/status | served | implemented |
| gateway.getBGPStatus | gateway/page.tsx | gateway | GET /gateway/bgp/status | served | implemented |
| gateway.listAnnouncedPrefixes | gateway/page.tsx | gateway | GET /gateway/bgp/prefixes | served | implemented |
| gateway.listIPAMPools | gateway/page.tsx | gateway | GET /gateway/ipam/pools | served | implemented |
| iam.listUsers | (d)/iam/users/page.tsx, dashboard, (d)/tenant/members/page.tsx, (d)/tenant/page.tsx | iam | GET /iam/tenants/{t}/users | served | implemented |
| iam.getUser | (d)/iam/users/[id]/user-detail-client.tsx | iam | GET /iam/tenants/{t}/users/{id} | served | implemented |
| iam.createUser | users/page.tsx | iam | POST /iam/tenants/{t}/users | served | implemented |
| iam.updateUser | users/page.tsx, user-detail-client.tsx | iam | PUT /iam/tenants/{t}/users/{id} | served | implemented |
| iam.deleteUser | users/page.tsx, tenant/members/page.tsx | iam | DELETE /iam/tenants/{t}/users/{id} | served | implemented |
| iam.assignRole | tenant/members/page.tsx | iam | POST /iam/tenants/{t}/users/{id}/roles (role in body) | - (server: `.../roles/{role}`) | **unimplemented** |
| iam.revokeRole | user-detail-client.tsx | iam | DELETE /iam/tenants/{t}/users/{id}/roles/{role} | served | implemented |
| iam.listRoles | (d)/iam/roles/page.tsx, permissions, users/page.tsx, user-detail-client.tsx | iam | GET /iam/tenants/{t}/roles | served | implemented |
| iam.getRole | (d)/iam/roles/[id]/role-detail-client.tsx | iam | GET /iam/tenants/{t}/roles/{id} | served | implemented |
| iam.createRole | (d)/iam/roles/new/page.tsx | iam | POST /iam/tenants/{t}/roles | served | implemented |
| iam.updateRole | role-detail-client.tsx | iam | PUT /iam/tenants/{t}/roles/{id} | served | implemented |
| iam.deleteRole | roles/page.tsx | iam | DELETE /iam/tenants/{t}/roles/{id} | served | implemented |
| iam.listGroups | (d)/iam/groups/page.tsx, permissions | iam | GET /iam/tenants/{t}/groups | served | implemented |
| iam.getGroup | (d)/iam/groups/[id]/group-detail-client.tsx | iam | GET /iam/tenants/{t}/groups/{id} | served | implemented |
| iam.createGroup | (d)/iam/groups/new/page.tsx | iam | POST /iam/tenants/{t}/groups | served | implemented |
| iam.deleteGroup | groups/page.tsx, group-detail-client.tsx | iam | DELETE /iam/tenants/{t}/groups/{id} | served | implemented |
| iam.listPolicies | (d)/iam/policies/page.tsx, permissions | iam | GET /iam/tenants/{t}/policies | served | implemented |
| iam.getPolicy | (d)/iam/policies/[name]/policy-detail-client.tsx | iam | GET /iam/tenants/{t}/policies/{id} | served | implemented |
| iam.createPolicy | (d)/iam/policies/new/page.tsx | iam | POST /iam/tenants/{t}/policies | served | implemented |
| iam.deletePolicy | policies/page.tsx, policy-detail-client.tsx | iam | DELETE /iam/tenants/{t}/policies/{id} | served | implemented |
| iam.listApps | (d)/iam/apps/page.tsx, (d)/iam/tokens/page.tsx | iam | GET /iam/tenants/{t}/apps | served | implemented |
| iam.getApp | (d)/iam/apps/[clientId]/app-detail-client.tsx | iam | GET /iam/tenants/{t}/apps/{id} | served | implemented |
| iam.registerApp | (d)/iam/apps/new/page.tsx, tokens/page.tsx | iam | POST /iam/tenants/{t}/apps | served | implemented |
| iam.deleteApp | apps/page.tsx, app-detail-client.tsx, tokens/page.tsx | iam | DELETE /iam/tenants/{t}/apps/{id} | served | implemented |
| iam.rotateAppSecret | tokens/page.tsx | iam | POST /iam/tenants/{t}/apps/{id}/rotate | served | implemented |
| idevid.getIDevIDInfo | (d)/devices/idevid/[id]/idevid-detail-client.tsx, (d)/tpm/keys/page.tsx, (d)/tpm/status/page.tsx | idevid | GET /idevid/info | served | implemented |
| idevid.generateIDevID | idevid-detail-client.tsx, features/devices/idevid-form.tsx, idevid-table.tsx | idevid | POST /idevid/generate | served | implemented |
| idevid.deleteIDevID | idevid-detail-client.tsx, idevid-table.tsx | idevid | DELETE /idevid | served | implemented |
| idevid.createIDevIDCSR | idevid-form.tsx | idevid | POST /idevid/csr | served | implemented |
| idevid.getIDevIDCertificate | idevid-detail-client.tsx, idevid-table.tsx, tpm/keys/page.tsx | idevid | GET /idevid/certificate | served | implemented |
| idevid.deleteIDevIDCertificate | idevid-detail-client.tsx, idevid-table.tsx | idevid | DELETE /idevid/certificate | served | implemented |
| idevid.getIAKInfo | tpm/keys/page.tsx, tpm/status/page.tsx | idevid | GET /idevid/iak | served | implemented |
| idevid.getIAKCertificate | tpm/keys/page.tsx | idevid | GET /idevid/iak/certificate | served | implemented |
| kms.listKeys | (d)/kms/page.tsx | kms | GET /kms/keys | served | implemented |
| kms.getKey | (d)/kms/[id]/key-detail-client.tsx | kms | GET /kms/keys/{name}[?version=] | served | implemented |
| kms.generateKey | kms/page.tsx | kms | POST /kms/keys | served | implemented |
| kms.deleteKey | kms/page.tsx, key-detail-client.tsx | kms | DELETE /kms/keys/{name}?pendingWindowDays=&force= | served | implemented |
| kms.rotateKey | kms/page.tsx | kms | POST /kms/keys/{id}/rotate | served | implemented |
| kms.exportKey | kms/page.tsx | kms | POST /kms/keys/{id}/export | - | **unimplemented** |
| kms.encrypt | key-detail-client.tsx | kms | POST /kms/encrypt (key in body) | - (server: `/kms/encrypt/{name}`) | **unimplemented** |
| kms.decrypt | key-detail-client.tsx | kms | POST /kms/decrypt | - (server: `/kms/decrypt/{name}`) | **unimplemented** |
| kms.sign | key-detail-client.tsx | kms | POST /kms/sign | - (server: `/kms/sign/{name}`) | **unimplemented** |
| kms.verify | key-detail-client.tsx | kms | POST /kms/verify | - (server: `/kms/verify/{name}`) | **unimplemented** |
| overlay.listVNIs | (d)/networking/overlays/page.tsx, hooks/use-overlay-vteps.ts | overlay | GET /overlay/vnis | served | **not-configured** (`sdn.overlay.enabled` is false; the service answers Unavailable without a controller) |
| overlay.createVNI | overlays/page.tsx | overlay | POST /overlay/vnis | served | **not-configured** (`sdn.overlay.enabled` is false; the service answers Unavailable without a controller) |
| overlay.deleteVNI | use-overlay-vteps.ts | overlay | DELETE /overlay/vnis/{vni} | served | **not-configured** (`sdn.overlay.enabled` is false; the service answers Unavailable without a controller) |
| overlay.listVTEPs | use-overlay-vteps.ts | overlay | GET /overlay/vteps | served | **not-configured** (`sdn.overlay.enabled` is false; the service answers Unavailable without a controller) |
| overlay.getVTEP | use-overlay-vteps.ts | overlay | GET /overlay/vteps/{nodeId} | served | **not-configured** (`sdn.overlay.enabled` is false; the service answers Unavailable without a controller) |
| overlay.listTunnels | use-overlay-vteps.ts | overlay | GET /overlay/tunnels | served | **not-configured** (`sdn.overlay.enabled` is false; the service answers Unavailable without a controller) |
| overlay.getTunnelStats | use-overlay-vteps.ts | overlay | GET /overlay/tunnels/stats | served | **not-configured** (`sdn.overlay.enabled` is false; the service answers Unavailable without a controller) |
| overlay.listRemoteMACs | use-overlay-vteps.ts | overlay | GET /overlay/macs | served | **not-configured** (`sdn.overlay.enabled` is false; the service answers Unavailable without a controller) |
| overlay.forgetMAC | use-overlay-vteps.ts | overlay | DELETE /overlay/macs | served | **not-configured** (`sdn.overlay.enabled` is false; the service answers Unavailable without a controller) |
| platform.getHealth | dashboard, (d)/platform/events, health, metrics, services | platform | GET /platform/health | served | implemented |
| platform.getMetrics | dashboard, health, metrics | platform | GET /platform/metrics | served | implemented |
| platform.getSystemInfo | health, metrics | platform | GET /platform/system | served | implemented |
| pxe.listDevices | (d)/networking/pxe/page.tsx | pxe | GET /pxe/devices | served | **not-configured** (no `pxe:` section; the service answers `SERVICE_NOT_CONFIGURED`) |
| pxe.getStatus | pxe/page.tsx | pxe | GET /pxe/status | served | **not-configured** (no `pxe:` section; the service answers `SERVICE_NOT_CONFIGURED`) |
| pxe.registerDevice | pxe/page.tsx | pxe | POST /pxe/devices | served | **not-configured** (no `pxe:` section; the service answers `SERVICE_NOT_CONFIGURED`) |
| sdn.listBridges | (d)/networking/sdn, flows, ports, vlans | sdn | GET /sdn/bridges | served | implemented |
| sdn.createBridge | sdn/page.tsx | sdn | POST /sdn/bridges | served | implemented |
| sdn.listPorts | ports/page.tsx | sdn | GET /sdn/bridges/{name}/ports | served | implemented |
| sdn.addPort | ports/page.tsx | sdn | POST /sdn/bridges/{name}/ports | served | implemented |
| sdn.deletePort | ports/page.tsx | sdn | DELETE /sdn/bridges/{name}/ports/{port} | served | implemented |
| sdn.listFlows | sdn/page.tsx, flows/page.tsx | sdn | GET /sdn/bridges/{name}/flows | served | implemented |
| sdn.addFlow | flows/page.tsx | sdn | POST /sdn/bridges/{name}/flows | served | implemented |
| sdn.deleteFlow | flows/page.tsx | sdn | DELETE /sdn/flows | served | implemented |
| sdn.listVLANs | vlans/page.tsx | sdn | GET /sdn/bridges/{id}/vlans | served | implemented |
| sdn.createVLAN | vlans/page.tsx | sdn | POST /sdn/bridges/{id}/vlans | served | implemented |
| sdn.deleteVLAN | vlans/page.tsx | sdn | DELETE /sdn/bridges/{b}/vlans/{vlan} | - (server: `DELETE /sdn/vlans/{vlan_id}`) | **unimplemented** |
| tenant.getTenant | dashboard, (d)/tenant/page.tsx | tenant | GET /tenants/{id} | served | implemented |
| tenant.getQuotas | (d)/tenant/quotas/page.tsx | tenant | GET /tenants/{id}/quotas | served | implemented |
| tenant.getUsage | quotas/page.tsx | tenant | GET /tenants/{id}/usage | served | implemented |
| tpm.getInfo | (d)/tpm/lockout, nvram, status | tpm | GET /tpm/info | served | implemented |
| tpm.getEK | tpm/keys, status | tpm | GET /tpm/ek | served | implemented |
| tpm.getSRK | tpm/keys, status | tpm | GET /tpm/srk | served | implemented |
| tpm.getEKCertificate | tpm/keys | tpm | GET /tpm/ek/certificate | served | implemented |
| tpm.getEventLog | (d)/tpm/eventlog/page.tsx | tpm | GET /tpm/eventlog | served | implemented |
| tpm.getPCRs | (d)/tpm/pcrs/page.tsx | tpm | POST /tpm/pcrs | served | implemented |
| tpm.readNVRAM | nvram | tpm | GET /tpm/nvram/{index} | served | implemented |
| tpm.defineNVRAM | nvram | tpm | POST /tpm/nvram | served | implemented |
| tpm.writeNVRAM | nvram | tpm | PUT /tpm/nvram/{index} | served | implemented |
| tpm.undefineNVRAM | nvram | tpm | DELETE /tpm/nvram/{index} | served | implemented |
| tpm.quote | (d)/tpm/quote/page.tsx | tpm | POST /tpm/quote | served | implemented |
| tpm.verifyQuote | quote/page.tsx | tpm | POST /tpm/quote/verify | served | implemented |
| tpm.seal | (d)/tpm/seal/page.tsx | tpm | POST /tpm/seal | served | implemented |
| tpm.unseal | seal/page.tsx | tpm | POST /tpm/unseal | served | implemented |
| tpm.extendPCR | hooks/use-tpm-ops.ts | tpm | POST /tpm/pcrs/extend | served | implemented |
| tpm.makeCredential | use-tpm-ops.ts | tpm | POST /tpm/make-credential | served | implemented |
| tpm.activateCredential | use-tpm-ops.ts | tpm | POST /tpm/activate-credential | served | implemented |
| tpm.getRandom | use-tpm-ops.ts | tpm | POST /tpm/random | served | implemented |
| vpn.getStatus | (d)/networking/vpn/page.tsx | vpn | GET /vpn/status | served | implemented |
| vpn.listPeers | vpn/page.tsx | vpn | GET /vpn/peers | served | implemented |
| vpn.enrolPeer | vpn/page.tsx | vpn | POST /vpn/peers | served | implemented |
| vpn.revokePeer | vpn/page.tsx | vpn | DELETE /vpn/peers/{device_id} | served | implemented |
| vpn.listPosturePolicies | vpn/page.tsx | vpn | GET /vpn/posture-policies | served | implemented |
| vpn.getPosturePolicy | vpn/page.tsx | vpn | GET /vpn/posture-policies/{name} | served | implemented |
| vpn.setPosturePolicy | vpn/page.tsx | vpn | PUT /vpn/posture-policies/{name} | served | implemented |
| vpn.deletePosturePolicy | vpn/page.tsx | vpn | DELETE /vpn/posture-policies/{name} | served | implemented |
| vtpm.listBundles | (d)/devices/vtpm/page.tsx | vtpm | GET /vtpm/bundles | served | implemented |
| vtpm.getBundle | (d)/devices/vtpm/[id]/vtpm-detail-client.tsx | vtpm | GET /vtpm/bundles/{id} | served | implemented |
| vtpm.createBundle | features/devices/vtpm-form.tsx | vtpm | POST /vtpm/bundles | served | implemented |
| vtpm.deleteBundle | vtpm-detail-client.tsx, vtpm-table.tsx | vtpm | DELETE /vtpm/bundles/{id} | served | implemented |
| vtpm.startBundle | hooks/use-vtpm-runtime.ts | vtpm | POST /vtpm/bundles/{id}/start | served | implemented |
| vtpm.stopBundle | use-vtpm-runtime.ts | vtpm | POST /vtpm/bundles/{id}/stop | served | implemented |
| vtpm.quoteBundle | use-vtpm-runtime.ts | vtpm | POST /vtpm/bundles/{id}/quote | served | implemented |
| vtpm.sealBundle | use-vtpm-runtime.ts | vtpm | POST /vtpm/bundles/{id}/seal | served | implemented |
| vtpm.unsealBundle | use-vtpm-runtime.ts | vtpm | POST /vtpm/bundles/{id}/unseal | served | implemented |
| vtpm.extendBundlePCR | use-vtpm-runtime.ts | vtpm | POST /vtpm/bundles/{id}/pcrs/extend | served | implemented |
| vtpm.readBundlePCR | use-vtpm-runtime.ts | vtpm | GET /vtpm/bundles/{id}/pcrs?pcr_index= | served | implemented |
| quicBaaSBackup.list | (d)/storage/backup/page.tsx | quicbaas/backup | GET /quicbaas/backups | served by `quicbaasStubRoutes` | **stubbed** (fixed empty list) |
| quicBaaSBackup.create | backup/page.tsx | quicbaas/backup | POST /quicbaas/backups | served by `quicbaasStubRoutes` | **stubbed** (mutationStub) |
| quicBaaSBackup.delete | backup/page.tsx | quicbaas/backup | DELETE /quicbaas/backups/{id} | - | **unimplemented** |
| quicBaaSBackup.restore | backup/page.tsx | quicbaas/backup | POST /quicbaas/backups/{id}/restore | - | **unimplemented** |
| quicBaaSObjectStorageAdmin.listBuckets | (d)/storage/objects/page.tsx | quicbaas/object-storage-admin | GET /quicbaas/storage/buckets | served by `quicbaasStubRoutes` | **stubbed** |
| quicBaaSObjectStorageAdmin.createBucket | objects/page.tsx | quicbaas/object-storage-admin | POST /quicbaas/storage/buckets | served by `quicbaasStubRoutes` | **stubbed** |
| quicBaaSObjectStorageAdmin.deleteBucket | objects/page.tsx | quicbaas/object-storage-admin | DELETE /quicbaas/storage/buckets/{name} | served by `quicbaasStubRoutes` | **stubbed** |
| quicBaaSObjectStorage.listObjects | objects/page.tsx | quicbaas/object-storage | GET /quicbaas/storage/buckets/{b}/objects | served by `quicbaasStubRoutes` | **stubbed** |
| quicBaaSObjectStorage.putObject | objects/page.tsx | quicbaas/object-storage | POST /quicbaas/storage/buckets/{b}/objects | - | **unimplemented** |
| quicBaaSObjectStorage.getObject | objects/page.tsx | quicbaas/object-storage | GET /quicbaas/storage/buckets/{b}/objects/{key} | - (DELETE only) | **unimplemented** |
| quicBaaSObjectStorage.deleteObject | objects/page.tsx | quicbaas/object-storage | DELETE /quicbaas/storage/buckets/{b}/objects/{key} | served by `quicbaasStubRoutes` | **stubbed** |
| quicBaaSTimeSeries.query | (d)/storage/timeseries/page.tsx | quicbaas/timeseries | POST /quicbaas/timeseries/query | - | **unimplemented** |
| quicBaaSTimeSeries.aggregate | timeseries/page.tsx | quicbaas/timeseries | POST /quicbaas/timeseries/aggregate | - | **unimplemented** |
| quicBaaSTimeSeries.deleteRange | timeseries/page.tsx | quicbaas/timeseries | POST /quicbaas/timeseries/delete | - | **unimplemented** |
| ntp status (api client) | hooks/use-ntp.ts | - | GET /ntp/status | served | implemented |
| ntp sources (api client) | use-ntp.ts | - | GET /ntp/sources | served | implemented |
| ntp step (api client) | use-ntp.ts | - | POST /ntp/step | served | implemented |

## B. Raw `fetch(` calls

| Caller | Route | Server | Status |
|---|---|---|---|
| (d)/compute/images/page.tsx | GET /api/v1/compute/images | served | implemented |
| (d)/compute/images/page.tsx | DELETE /api/v1/compute/images/{ref} | served | implemented |
| (d)/devices/idevid/page.tsx | GET /api/v1/idevid | served | implemented |
| (d)/devices/idevid/page.tsx | GET /api/v1/idevid/expiring | served | implemented |
| (d)/networking/ipam/page.tsx | GET /api/v1/sdn/gateway/ipam/pools | served | implemented |
| (d)/networking/ipam/page.tsx | GET /api/v1/sdn/gateway/ipam/allocations?pool_id= | served | implemented |
| (d)/networking/ipam/page.tsx | PUT /api/v1/sdn/gateway/ipam/pools/{id} | served | implemented |
| (d)/networking/ipam/page.tsx | POST /api/v1/sdn/gateway/ipam/pools | served | implemented |
| (d)/networking/ipam/page.tsx | DELETE /api/v1/sdn/gateway/ipam/pools/{id} | served | implemented |
| (d)/networking/zones/page.tsx | GET /api/v1/sdn/zones | served | implemented |
| (d)/networking/zones/page.tsx | PUT /api/v1/sdn/zones/{name} | served | implemented |
| (d)/networking/zones/page.tsx | POST /api/v1/sdn/zones | served | implemented |
| (d)/networking/zones/page.tsx | DELETE /api/v1/sdn/zones/{name} | served | implemented |
| (d)/platform/config/page.tsx | GET /api/v1/platform/config | served | implemented |
| (d)/platform/config/page.tsx | GET /api/v1/platform/config/snapshots | served | implemented |
| (d)/platform/config/page.tsx | POST /api/v1/platform/config/snapshots | served | implemented |
| (d)/platform/config/page.tsx | POST /api/v1/platform/config/snapshots/{id}/rollback | served | implemented |
| (d)/platform/config/page.tsx | DELETE /api/v1/platform/config/snapshots/{id} | served | implemented |
| (d)/platform/config/page.tsx | POST /api/v1/platform/config/reload | served | implemented |
| (d)/platform/logs/page.tsx | GET /api/v1/platform/logs/services | served | implemented |
| (d)/platform/logs/page.tsx | GET /api/v1/platform/logs?… | served | implemented |
| app/admin/invitations/page.tsx | GET /api/v1/invitations | served | implemented |
| app/admin/invitations/page.tsx | POST /api/v1/invitations | served | implemented |
| app/admin/invitations/page.tsx | DELETE /api/v1/invitations/{id} | served | implemented |
| app/admin/tenant/page.tsx | GET /api/v1/tenant | - (only `/tenants`) | **unimplemented** |
| app/auth/login/page.tsx | POST /api/v1/login | served | implemented (password login is closed: every request answers 403) |
| app/auth/login/page.tsx | POST /api/v1/webauthn/login/begin | served | implemented |
| app/auth/login/page.tsx | POST /api/v1/webauthn/login/finish | served | implemented |
| app/auth/webauthn/page.tsx | POST /api/v1/webauthn/registration/begin | served | implemented |
| app/auth/webauthn/page.tsx | POST /api/v1/webauthn/registration/finish | served | implemented |
| app/auth/webauthn/page.tsx | POST /api/v1/webauthn/login/begin | served | implemented |
| app/auth/webauthn/page.tsx | POST /api/v1/webauthn/login/finish | served | implemented |
| components/security/add-factor-wizard.tsx | POST /api/v1/users/{id}/factors/mtls/issue-cert | - | **unimplemented** |
| components/security/add-factor-wizard.tsx | POST /api/v1/webauthn/register/begin | - (server: `/webauthn/registration/begin`) | **unimplemented** |
| hooks/use-registry.ts | GET /api/v1/compute/images/status | served | implemented |
| hooks/use-registry.ts | GET /v2/{name}/tags/list | served by the `/v2` registry router | implemented |
| hooks/use-registry.ts | DELETE /v2/{name}/manifests/{ref} | served by the `/v2` registry router | implemented |
| hooks/use-reported-gateways.ts | GET /api/v1/gateway/state | served | implemented |
| utils/auth-factors-api.ts | GET /api/v1/users/{id}/factors | served by `quicbaasStubRoutes` | **stubbed** (fixed empty list) |
| utils/auth-factors-api.ts | POST /api/v1/users/{id}/factors | - | **unimplemented** |
| utils/auth-factors-api.ts | DELETE /api/v1/users/{id}/factors/{fid} | - | **unimplemented** |
| utils/auth-factors-api.ts | PUT /api/v1/users/{id}/factors/{fid}/rotate | - | **unimplemented** |
| utils/auth-factors-api.ts | PATCH /api/v1/users/{id}/factors/{fid}/label | - | **unimplemented** |
| utils/auth-factors-api.ts | PUT /api/v1/tenants/{t}/security/mfa-policy | - | **unimplemented** |
| utils/auth-factors-api.ts | HEAD /api/v1/auth/mtls/probe | - | **unimplemented** |

## Counts per status

| Table | implemented | unimplemented | stubbed | not-configured | Rows |
|---|---|---|---|---|---|
| A | 151 | 15 | 7 | 12 | 185 |
| B | 35 | 9 | 1 | 0 | 45 |
| Total | 186 | 24 | 8 | 12 | 230 |

The default configuration enables `sdn`, `sdn.gateway` and `ntp`. It leaves
`sdn.overlay` off and has no `pxe:` section.

## Handlers that need a backend

- **Invitations**: `InvitationGRPCService` answers `Unimplemented` until the
  daemon hands it an invitation service with `SetService`.
- **ca.getCRL**: `CAGRPCService` answers `Unimplemented` when the configured CA
  cannot generate a CRL.
- **Stubs**: `quicbaasStubRoutes` in `pkg/webservice/v1/router.go` registers the
  fixed-data handlers. A stubbed create echoes the request body and a
  stubbed delete answers `deleted: true`; neither stores or removes anything.

## Calls the server does not serve

- `ca.downloadCertificatePEM`: `GET /ca/certificates/{serial}/download`
- `iam.assignRole`: `POST /iam/tenants/{t}/users/{id}/roles` (server: `.../roles/{role}`)
- `kms.exportKey`: `POST /kms/keys/{id}/export`
- `kms.encrypt`: `POST /kms/encrypt` (server: `/kms/encrypt/{name}`)
- `kms.decrypt`: `POST /kms/decrypt` (server: `/kms/decrypt/{name}`)
- `kms.sign`: `POST /kms/sign` (server: `/kms/sign/{name}`)
- `kms.verify`: `POST /kms/verify` (server: `/kms/verify/{name}`)
- `sdn.deleteVLAN`: `DELETE /sdn/bridges/{b}/vlans/{vlan}` (server: `DELETE /sdn/vlans/{vlan_id}`)
- `quicBaaSBackup.delete`: `DELETE /quicbaas/backups/{id}`
- `quicBaaSBackup.restore`: `POST /quicbaas/backups/{id}/restore`
- `quicBaaSObjectStorage.putObject`: `POST /quicbaas/storage/buckets/{b}/objects`
- `quicBaaSObjectStorage.getObject`: `GET /quicbaas/storage/buckets/{b}/objects/{key}` (DELETE only)
- `quicBaaSTimeSeries.query`: `POST /quicbaas/timeseries/query`
- `quicBaaSTimeSeries.aggregate`: `POST /quicbaas/timeseries/aggregate`
- `quicBaaSTimeSeries.deleteRange`: `POST /quicbaas/timeseries/delete`
- `GET /api/v1/tenant` (only `/tenants`)
- `POST /api/v1/users/{id}/factors/mtls/issue-cert`
- `POST /api/v1/webauthn/register/begin` (server: `/webauthn/registration/begin`)
- `POST /api/v1/users/{id}/factors`
- `DELETE /api/v1/users/{id}/factors/{fid}`
- `PUT /api/v1/users/{id}/factors/{fid}/rotate`
- `PATCH /api/v1/users/{id}/factors/{fid}/label`
- `PUT /api/v1/tenants/{t}/security/mfa-policy`
- `HEAD /api/v1/auth/mtls/probe`
