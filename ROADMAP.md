# go-trusted-platform roadmap

> **Status: REFERENCE** · Last verified: 2026-11-22
> The one roadmap of this repository. [docs/SPEC.md](docs/SPEC.md) specifies the features; this file orders them and names each by its SPEC table name. The issue tracker is the backlog.

## Mission
The trusted-computing platform product and control plane: provisioning, node and workload attestation (Attester and Relying Party), SDN, the `gatewayd` edge gateway, the attestation-gated OCI registry, DNS, tenancy and fleet ops. Layer 5 of the stack: it embeds go-quicbaas as a library and re-exports through `sdk/go` every go-quicbaas service, with the go-qrdb database and go-xkms hardware crypto services beneath it, adding its platform services on top.

## Milestones
- [Dev complete](../../milestone/16) — RC

## Complete
- **barrier** — data at rest behind one encryption layer with init, unseal and seal — [v0.1.0-alpha](../../releases/tag/v0.1.0-alpha) — done
- **bmc** — out-of-band control over IPMI and Redfish with a pinned BMC certificate — [v0.1.0-alpha](../../releases/tag/v0.1.0-alpha) — done
- **bootstrap** — a seed with control-plane, gateway and compute templates, the EK policy, EK certificates named in `bootstrap.yaml`, and every NBD package behind one build tag — [docs/bootstrap/](docs/bootstrap/) — done
- **ca** — the stack's CA and ACME, re-exported through the go-quicbaas SDK — [v0.1.0-alpha](../../releases/tag/v0.1.0-alpha) — done
- **cluster** — the deployment's one go-qrdb cluster, re-exported through `sdk/go` — [v0.1.0-alpha](../../releases/tag/v0.1.0-alpha) — done
- **device** — profiles and enrolled devices, checked against each other — [v0.1.0-alpha](../../releases/tag/v0.1.0-alpha) — done
- **eab** — ACME External Account Binding for expected machines — [v0.1.0-alpha](../../releases/tag/v0.1.0-alpha) — done
- **gateway** — `gatewayd`, a separate binary with independently enabled service sections — [docs/gateway/](docs/gateway/) — done
- **health** — per-subsystem health that no hung probe blocks — [v0.1.0-alpha](../../releases/tag/v0.1.0-alpha) — done
- **iam** — the stack's IAM, OIDC and RBAC, re-exported — [v0.1.0-alpha](../../releases/tag/v0.1.0-alpha) — done
- **ima** — Linux IMA provisioned on installed nodes — [v0.1.0-alpha](../../releases/tag/v0.1.0-alpha) — done
- **ipxe** — the first executable of an unprovisioned machine, chosen at network boot for legacy-BIOS and UEFI PXE ROMs — [docs/ipxe/](docs/ipxe/) — done
- **kms** — keys on TPM, PKCS#11, cloud KMS or software through the stack's key management — [v0.1.0-alpha](../../releases/tag/v0.1.0-alpha) — done
- **ntp** — trustworthy node time — [v0.1.0-alpha](../../releases/tag/v0.1.0-alpha) — done
- **policy-engines** — access questions to go-qrdb ABAC and evidence questions to OPA, the switch-port decision included; Rego in the datastore with the embedded set as the floor; OPA behind one build tag — [docs/security/](docs/security/) — done
- **proxy** — an attestation-aware reverse proxy — [v0.1.0-alpha](../../releases/tag/v0.1.0-alpha) — done
- **secrets** — secret URIs resolved in configuration — [v0.1.0-alpha](../../releases/tag/v0.1.0-alpha) — done
- **security** — rate limiters, input validators and the embedded OPA engine — [v0.1.0-alpha](../../releases/tag/v0.1.0-alpha) — done
- **switch** — switch ports moved between restricted and production networks over SSH — [v0.1.0-alpha](../../releases/tag/v0.1.0-alpha) — done
- **trust** — the platform anchor and the `trust.bootstrap` and `trust.bmc` resolver — [v0.1.0-alpha](../../releases/tag/v0.1.0-alpha) — done
- **web** — the control panel served by `platformd` — [v0.1.0-alpha](../../releases/tag/v0.1.0-alpha) — done
- **sdk-javascript** — the TypeScript SDK for web applications — [v0.1.0-alpha](../../releases/tag/v0.1.0-alpha) — done
- **remote-deploy** — remote agent deploy over QUIC, replacing SSH — [#2613](../../issues/2613) — done
- **objectstorage** — objects put, read, listed and copied over the go-quicbaas data plane on every transport — [docs/objectstorage/](docs/objectstorage/api-reference.md) — done
- **fips** — a FIPS build and runtime mode in which an unapproved algorithm is refused with a typed error — [docs/fips/](docs/fips/architecture.md) — done
- **anycast-origination** — `gatewayd` originates a configured prefix only while its health checks pass and its attestation verdict affirms — [#3010](../../issues/3010) — done
- **ha-raft-template** — the three-node control plane — [configs/platform/templates/README.md](configs/platform/templates/README.md) — done
- **p2p-legacy-removal** — the unwired libp2p code, the `platform_p2p` tag and `WITH_P2P`, the DHT IPAM backend and its `dht` name, and the gateway's self-reported reputation, age and uptime gate removed — [docs/p2p/](docs/p2p/README.md) — done

## Now
- **factory-image** — the Raspberry Pi factory image — [#669](../../issues/669) — open
- **firmware** — AVR support on trusted-firmware — [#773](../../issues/773) — open
- **device-enrollment** — AVR enrollment, device registry and gateway relay — [#1095](../../issues/1095) — open
- **sdk** — the go-quicbaas services in the re-export manifest re-exported, the manifest enforced by an architecture test — [#1948](../../issues/1948) — open
- **vpn** — the attested remote-access VPN: multi-protocol surface, CLI and client agent — [#2421](../../issues/2421) — open
- **installer** — a booting node authenticates to the control-plane API with its IDevID over mTLS, the install-completion webhook included — [SPEC Features](docs/SPEC.md#features) — open
- **provisioning** — a bare machine becomes a trusted node with no login; PXE state in the deployment datastore — [SPEC Features](docs/SPEC.md#features) — open
- **release-readiness** — every test package in a CI stage, each behaviour tested once at the uppermost layer that reaches it — [#2350](../../issues/2350) — open
- **maintenance** — standing row for dependency updates and CI configuration — [#2376](../../issues/2376) — open
- **docs-match-main** — the SPEC statuses, the `docs/<feature>/` folders, the README, the API and SDK reference and the operator guides describe what main does today — [#3485](../../issues/3485) — open

## Next
- **attestation** — the SDK peer verifier replaces the VM verifier and the DevID validator — [SPEC Features](docs/SPEC.md#features) — open
- **auth** — users held in go-quicbaas IAM, no user store of the platform's own; the daemon REST plane authenticates and authorises only through the go-quicbaas SDK (IAM, JWT, WebAuthn, PIV, mTLS, RBAC/ABAC), with no auth model, route guard or token format of its own — [#646](../../issues/646) — open
- **daemon** — the platform's API served as a module of the unified node, so one front door authenticates, authorizes and audits platform and plugin surfaces — [#3329](../../issues/3329) — open
- **installer** — root seal on `luks-root` and offline unseal from the `.tpmpolicy` binding record — [#1695](../../issues/1695) — blocked: waits on the go-quicbaas tag that carries go-xkms#1443 step 3
- **registry** — an attestation-gated OCI registry with no registry key on the daemon's disk; the copy is removed when go-quicbaas `oci-registry` lands — [#3188](../../issues/3188) — open
- **luks** — the LUKS service on a real backend — [#1692](../../issues/1692) — open
- **tenant** — tenant VRFs and the platform-services VRF — [#301](../../issues/301) — open
- **device-enrollment** — enrollment from pre-defined device configurations through enroll-01 and endorse-01, continuously attested — [#1095](../../issues/1095) — open
- **authfactor-enroll-grant** — a user enrolls its own client-auth certificate, an administrator one for any user of its tenant — [#3333](../../issues/3333) — open
- **iam-app-lifecycle** — OAuth2 application registration, update and secret rotation through the go-quicbaas SDK — [#3336](../../issues/3336) — open
- **volume** — go-blockstore volumes on go-qrdb's volume pools, with the trust and workload wiring — [#92](../../issues/92) — open
- **pi-node-roles** — control-plane, compute and gateway templates for raspberrypi — [Raspberry Pi templates](configs/platform/templates/dedicated/raspberrypi/README.md) — open
- **public-surface-stability** — every public surface listed with its version and guarded against incompatible change from the version 1 release-candidate freeze; every extension contract of the platform stable at version 1 — [#2993](../../issues/2993) — open
- **vtpm** — each attestable VM's vTPM run by the go-xkms supervisor through the go-quicbaas SDK, encrypted state, a 0700 bundle root, no plaintext private key; gtp's own swtpm package removed — [#3073](../../issues/3073) — blocked: waits on the go-xkms `vtpm-instances` and `vtpm-state-package` tags re-exported by go-quicbaas `vtpm-reexport`
- **attestation** — a device's standing from go-xkms: the daemon answers go-xkms's challenges with its keeper, a device that runs nothing of ours is asked by go-xkms's engine; enforcement, the verbs, both SDKs and the command line read go-xkms's record; the platform's collector, report stores and first-use baseline are removed in one release with the nodes (slices `standing-from-go-xkms` to `reporting-removed`) — [docs/plans/device-standing-and-tpm-auto.md](docs/plans/device-standing-and-tpm-auto.md) — blocked: waits on the go-quicbaas re-export of go-xkms `attestation-keeper`, `identity-standing`, `reference-value-sets` and `attestation-verdict-api`
- **sdn** — the quarantine manager places a hold on a device it quarantines or blocks, as the source `platform`, and lifts it on restore — [docs/plans/device-standing-and-tpm-auto.md](docs/plans/device-standing-and-tpm-auto.md) — blocked: waits on the go-quicbaas re-export of go-xkms `identity-standing`
- **tpm** — `ldevid create` gets its certificate by `device-attest-01` (slice `ldevid-attested`) — [docs/plans/device-standing-and-tpm-auto.md](docs/plans/device-standing-and-tpm-auto.md) — blocked: waits on the go-quicbaas re-export of go-xkms `acme-order-profile`
- **tpm** — `auto: true` on each key block of the configuration templates, no simulator setting or build switch, the console's end-to-end server on swtpm (slice `tpm-auto-in-templates`) — [docs/plans/device-standing-and-tpm-auto.md](docs/plans/device-standing-and-tpm-auto.md) — blocked: waits on go-xkms `tpm-auto-configuration` in the go-quicbaas pin
- **sdk-attestation-appraisal** — the go-xkms Verifier appraisal, attestation results and verifier registry through `sdk/go` — [#3011](../../issues/3011) — open
- **sdk-quic-transport** — a QUIC listener and dialer constructor in `sdk/go`, its TLS configuration from the stack's one constructor — [SPEC Features](docs/SPEC.md#features) — open
- **avr-attestation** — the AVR devices reached through the go-quicbaas SDK, with no trusted-firmware module imported by the platform; the provider itself is built — [#773](../../issues/773) — open
- **gateway-supervisor** — the gateway services as one process each, process-class units under the go-quicbaas node agent, the zebra-role route owner and BGP graceful restart — [#2610](../../issues/2610) — open
- **kubernetes-commands** — the `platformctl kube cluster` command group behind the `kubernetes` tag, with no Kubernetes module linked into `platformctl` — DC: [docs/kubernetes-commands/](docs/kubernetes-commands/README.md) — open
- **reproducible-builds** — two builds of one commit are byte-identical; CI builds each release target twice and compares — [#3451](../../issues/3451) — open
- **dns** — the platform's names as records in the system tenant's trusted domains, written through go-quicbaas; no DNS server in the platform once `quicbaas.coredns` passes the platform's DNS tests, and the DNS shipped in v0.1.0-alpha stays until then — [docs/dns/](docs/dns/architecture.md) — blocked: waits on go-quicbaas `trusted-domains`, `dns` and `plugin-ingress`
- **gpu-assignment** — a GPU assigned to a confidential or trusted VM unit, its firmware inventory and report in the unit's manifest — [SPEC Features](docs/SPEC.md#features) — open
- **tenant-traffic-metering** — traffic metered per tenant at the gateway and at each node's unit ports — [#3022](../../issues/3022) — open
- **plugin-host-for-agent** — a system-tenant plugin unit served through a listener the go-quicbaas host holds — [#3008](../../issues/3008) — open
- **compute** — one driver contract over local QEMU/KVM and containers, AWS, GCP and Azure; in progress until the seam rows below are in — DC: [docs/compute/](docs/compute/) — open

## Later
- **sbom** — signed CycloneDX SBOM per released artifact; licence check on every PR against `docs/licence-allowlist` — [#3458](../../issues/3458) — open
- **platform-agents** — the infrastructure operations profile: the platform's own agents for trusted computing, provisioning, fleet monitoring and upgrades, on the go-quicbaas profile seam; not started — [#2617](../../issues/2617) — open
- **unified-login** — the platform's own tokens, login, WebAuthn code, user store and IAM mirror deleted; go-quicbaas SDK identities, sessions and token guard used directly; sign-up admission with payment, quotas and entitlements — [#3437](../../issues/3437) — blocked: waits on #3436 and the go-quicbaas unified login release
- **sev-snp** — SEV-SNP guest attestation reports appraised as RFC 9334 Evidence, the report and AMD chain verified by go-xkms through the go-quicbaas SDK; accepted on a confidential VM of the class, which may be a cloud instance; not started — [#2616](../../issues/2616) — open
- **sev-snp** — SEV-SNP guests through the compute orchestrator, on a local QEMU/KVM host or as a cloud confidential VM, with the guest's vTPM bound to its SNP report; not started — [#2616](../../issues/2616) — open
- **sev-snp** — the SEV-SNP suites on a dedicated SEV-SNP host as a CI runner, after they pass on a confidential VM of the class; not started — [#2616](../../issues/2616) — blocked: waits for a dedicated SEV-SNP host
- **service-vip** — a stable, balanced address and DNS name per service in the tenant's VRF — DC: [docs/service-vip/](docs/service-vip/README.md) — open
- **service-ingress** — HTTP routes declared per service, through gatewayd's reverse proxy with ACME certificates — DC: [docs/service-ingress/](docs/service-ingress/README.md) — open
- **workload-network-policy** — selector policy at each instance's port, default deny, ports admitted on attestation — DC: [docs/workload-network-policy/](docs/workload-network-policy/README.md) — open
- **confidential-node** — a platform node as a tenant-dedicated confidential VM with everything that touches tenant data inside the guest — DC: [docs/confidential-node/](docs/confidential-node/README.md) — open
- **tdx** — Intel TDX confidential guests with the same node lifecycle as sev-snp, accepted on a confidential VM of the class — DC: [docs/tdx/](docs/tdx/README.md) — open
- **confidential-recovery** — tenant state recovered by attestation alone, upgrades widened only by logged signed measurements, cold start by custodian quorum — DC: [docs/confidential-recovery/](docs/confidential-recovery/README.md) — open
- **attestation-api** — the auditor bundle: evidence, reference values, verdict and log proofs, checked offline — DC: [docs/attestation-api/](docs/attestation-api/README.md) — open
- **descriptor-apply** — the go-quicbaas descriptor command (apply, diff, get, delete, prune) mounted in platformctl — DC: [docs/descriptor-apply/](docs/descriptor-apply/README.md) — open
- **platform-services** — every platform service outside the core as a system-tenant unit that restarts on its own, with a plugin manifest and only its grant — DC: [docs/platform-services/](docs/platform-services/README.md) — open
- **deployment-modes** — one configuration selects all-in-one, split or units for a node — DC: [docs/deployment-modes/](docs/deployment-modes/README.md) — open
- **seed-bootstrap** — platformctl bootstrap hydrates the control plane with the stack's one signed seed kind — DC: [docs/seed-bootstrap/](docs/seed-bootstrap/README.md) — open
- **seed-trust-measurement** — the seed trust key in the measured boot configuration and the reference values — DC: [docs/seed-trust-measurement/](docs/seed-trust-measurement/README.md) — open
- **platform-writer-class** — every platform object records one writer class and refuses a change from another — DC: [docs/platform-writer-class/](docs/platform-writer-class/README.md) — open
- **platform-iac-contract** — every platform object kind meets the infrastructure-as-code contract on every transport and in the SDK — DC: [docs/platform-iac-contract/](docs/platform-iac-contract/README.md) — open
- **compute-provider-seam** — one driver contract for every compute backend: descriptor, exported registration, one error taxonomy; core code names no provider — DC: [#3839](../../issues/3839) — blocked: see issue
- **compute-provider-instances** — any number of named compute backends in one deployment, each naming a backend type and a cloud account — DC: [#3840](../../issues/3840) — blocked: see issue
- **compute-conformance** — one exported suite every compute backend passes; CI builds every compute tag — DC: [#3841](../../issues/3841) — blocked: see issue
- **compute-local** — the QEMU/KVM and container backends under provider `local`, on the contract and the suite — DC: [#3842](../../issues/3842) — blocked: see issue
- **compute-aws** — the EC2 backend on the contract: lifecycle, disks, seed, quota, credentials only from the cloud account — DC: [#3843](../../issues/3843) — blocked: see issue
- **compute-gcp** — the Compute Engine backend on the contract: lifecycle, disks, seed, quota, credentials only from the cloud account — DC: [#3845](../../issues/3845) — blocked: see issue
- **compute-azure** — the Azure backend on the contract: lifecycle, disks, seed, quota, credentials only from the cloud account — DC: [#3848](../../issues/3848) — blocked: see issue
- **cloud-confidential-class** — a confidential class on an instance request, mapped per cloud and refused before any call that bills; evidence from the guest — DC: [#3849](../../issues/3849) — blocked: see issue
- **cloud-node-image** — one node-image artefact per provider image format, with reference values per image, provider and class — DC: [#3850](../../issues/3850) — blocked: see issue
- **cloud-seed-delivery** — the signed seed through the provider's user-data or metadata channel; no private key in it — DC: [#3851](../../issues/3851) — blocked: see issue
- **cloud-node-network** — cloud nodes on the platform overlay; a tenant's VRF spans local and cloud nodes — DC: [#3852](../../issues/3852) — blocked: see issue
- **cloud-load-balancer** — a pass-through layer-4 load balancer and public address, local and on each cloud; never ends TLS — DC: [#3853](../../issues/3853) — blocked: see issue
- **cloud-placement-labels** — provider, region, zone and instance family from the provider-signed document, shown apart from attested attributes — DC: [#3854](../../issues/3854) — blocked: see issue
- **cloud-confidential-ci** — scheduled jobs that prove each confidential class on each provider; nothing starts before the accounts and the ceiling are named — DC: [#3855](../../issues/3855) — blocked: see issue
- **boot-chain-collection** — the firmware event log, IMA list and Secure Boot state added to the node's round of continual attestation — DC: [#3864](../../issues/3864) — blocked: see issue
- **node-image-reference-values** — signed reference values, provenance and SBOM for every node image release — DC: [#3865](../../issues/3865) — blocked: see issue
- **device-firmware-inventory** — device firmware revisions recorded in the launch register — DC: [#3866](../../issues/3866) — blocked: see issue
- **host-guest-linkage** — the host's layers under a confidential guest — DC: [#3867](../../issues/3867) — blocked: see issue
- **manifest-endpoint** — the reverse proxy mounts go-xkms's handler: a service's manifest at the well-known path, with fresh challenges — DC: [#3868](../../issues/3868) — blocked: see issue
- **manifest-call-enforcement** — connections refused when the peer's manifest fails the caller's policy — DC: [#3869](../../issues/3869) — blocked: see issue
- **manifest-console** — the manifest, its history and a filter over the deployment's own services in the web console — DC: [#3870](../../issues/3870) — blocked: see issue
- **manifest-commands** — `platformctl manifest` get, verify, history, diff, watch, list and policy test — DC: [#3871](../../issues/3871) — blocked: see issue
- **kubernetes-manifest** — a Pod's manifest and manifest policy — DC: [#3872](../../issues/3872) — blocked: see issue
- **declared-claim-schemas** — the first declared-claim schemas; a tenant registers its own under a trusted domain — DC: [#3873](../../issues/3873) — blocked: see issue
- **platform-manifest-removal** — the platform's own host manifest, its operations, verbs and stored records removed; the VPN admits on go-xkms's result — DC: [#3932](../../issues/3932) — blocked: see issue
- **p2p** — the platform's part of the letstrust.net peer-to-peer network, the free tier; plan, ownership and order in docs/p2p/; letstrust.net carries network-search, workload-host-role, attested-capability-records, cross-provider-placement, signed-usage-records, plugin-marketplace, hosted-offerings, provider-onboarding-module — DC: [docs/p2p/](docs/p2p/README.md) — open
- **network-admission** — accounts with a hardware-authenticator administrator, operator onboarding, node admission on a hardware root used once per network — DC: [#3933](../../issues/3933) — blocked: see issue
- **anycast-ingress** — the anycast prefix originated by gatewayd only while healthy and attested, with hysteresis and a last-announcer floor; long sessions handed to a site address — DC: [#3934](../../issues/3934) — blocked: see issue
- **platform-provider-seam** — the SDK surface the platform's OpenTofu provider consumes — DC: [docs/platform-provider-seam/](docs/platform-provider-seam/README.md) — open
- **tenant-isolation-class** — two tenant isolation classes: confined to a serving set on the shared network, or a dedicated cluster — DC: [docs/tenant-isolation-class/](docs/tenant-isolation-class/README.md) — open
- **kubernetes-assess** — the assess command of plugin `quicbaas.kube` shown in platformctl: per-object classification and an image report — DC: [docs/kubernetes-assess/](docs/kubernetes-assess/README.md) — open
- **kubernetes-import** — the import command of plugin `quicbaas.kube` shown in platformctl: documented kinds to unsigned native descriptors — DC: [docs/kubernetes-import/](docs/kubernetes-import/README.md) — open
- **kubernetes-network** — Pod and service ranges from the tenant's IPAM, routed by the SDN with no CNI plugin or kube-proxy — DC: [docs/kubernetes-network/](docs/kubernetes-network/README.md) — open
- **kubernetes-dns** — the cluster zone served by the platform DNS — DC: [docs/kubernetes-dns/](docs/kubernetes-dns/README.md) — open
- **kubernetes-api** — the platform's side of the API front that plugin `quicbaas.kube` runs: the tenant's control nodes, its database's placement and its VRF — DC: [docs/kubernetes-api/](docs/kubernetes-api/README.md) — open
- **kubernetes-controllers** — the controllers of plugin `quicbaas.kube` write native documents; the platform's own rows enforce them — DC: [docs/kubernetes-controllers/](docs/kubernetes-controllers/README.md) — open
- **kubernetes-compatibility** — the kind matrix, chart corpus result and end-to-end pass list of plugin `quicbaas.kube`, run on the platform's network — DC: [docs/kubernetes-compatibility/](docs/kubernetes-compatibility/README.md) — open
- **kubernetes-node-image** — a signed node image per supported minor, with attested join and no bootstrap token — DC: [docs/kubernetes-node-image/](docs/kubernetes-node-image/README.md) — open
- **kubernetes-cluster** — create, scale and delete a tenant's cluster on its own control nodes — DC: [docs/kubernetes-cluster/](docs/kubernetes-cluster/README.md) — open
- **kubernetes-csi** — a CSI facade over platform volumes, opened as LUKS2 inside the guest — DC: [docs/kubernetes-csi/](docs/kubernetes-csi/README.md) — open
- **kubernetes-upgrade** — control-plane upgrades as releases, nodes replaced, version skew refused — DC: [docs/kubernetes-upgrade/](docs/kubernetes-upgrade/README.md) — open
- **kubernetes-conformance** — the upstream Kubernetes conformance suite run per supported minor in a scheduled job, results published as evidence — DC: [docs/kubernetes-conformance/](docs/kubernetes-conformance/README.md) — open
- **platform-extension-points** — the platform's extension points registered with the go-quicbaas extension host; no loader, registry or grant store of its own — DC: [docs/platform-extension-points/](docs/platform-extension-points/README.md) — open
- **platform-kinds** — the platform's object kinds served through the kind registry — DC: [docs/platform-kinds/](docs/platform-kinds/README.md) — open
- **network-function-units** — a plugin unit as a port in a policy-declared service chain, seeing only the traffic steered to it — DC: [docs/network-function-units/](docs/network-function-units/README.md) — open
- **gateway-inspection** — the gateway's inspection section: a tenant sees inside the outbound TLS of its workloads on the platform's network, off by default, with go-quicbaas's inspection package — DC: [docs/gateway-inspection/](docs/gateway-inspection/README.md), [docs/plans/3678.md](docs/plans/3678.md) — open
- **plugin-console** — a plugin's own front end in a sandboxed frame in the platform console, on the go-quicbaas `plugin-ui` bridge — DC: [docs/plugin-console/](docs/plugin-console/README.md) — open
- **console-composition** — the platform joins the node as a module and its placeholder routes go; `trusted-platform-sdk` uses the SDKs below; the console mounts the lower consoles' screens and is rebuilt in Svelte 5 in trusted-platform-console (company ruling 2229) — [#4044](../../issues/4044) — blocked: waits on `unified-login` and go-quicbaas `one-route-shape`, `typescript-sdk-composition`, `console-composition`
- **client-desktop-app** — the desktop app of `platformctl`, built on its scaffold: its own frame on the consoles' released screens, sign-in as the command line, one bridge call, the local daemon in process with no listener; in a build only under the tag `desktop`, released for Linux beside the plain command line — [#4062](../../issues/4062) — blocked: waits on go-quicbaas `client-desktop-app`, `console-composition` and go-qrdb `sdk-raw-request`
- **web-console-switch** — `platformd`'s web console is in a build only under the tag `webui` (it replaces `platform_web`); no setting; both builds are released — [#4059](../../issues/4059) — blocked: waits on go-quicbaas `web-console-switch`
- **plugin-commands** — plugin command tables rendered in `platformctl` — DC: [docs/plugin-commands/](docs/plugin-commands/README.md) — open
- **vtpm-host-binding** — every VM quote returned with the host's binding quote; vTPM EK certificates only through go-xkms `vtpm-ek-issuance` — [#3074](../../issues/3074) — blocked: waits on the go-xkms `vtpm-ek-issuance` and `virtual-tpm-appraisal` tags
- **vtpm-migration** — a vTPM guest migrates only to a destination go-xkms appraised at an equal or higher class; the source destroys its state and the EK certificate is reissued — [#3075](../../issues/3075) — blocked: waits on the go-xkms `vtpm-state-package` tag and on vtpm-host-binding
- **in-guest-vtpm** — SEV-SNP guests from one measured IGVM image with the SVSM vTPM, ephemeral state; recorded evidence first, then an SNP host — [#3076](../../issues/3076) — blocked: waits on go-xkms `confidential-vm-appraisal`, KVM planes upstream, and SNP hardware for live acceptance
- **measured-direct-boot** — a confidential guest boots a signed unified kernel image whose kernel, initrd and command line are covered by hardware-rooted evidence; no host-written variable store; a read-only root under dm-verity — [#4053](../../issues/4053) — blocked: waits on sev-snp (the class marker and the SNP launch options), and on a confidential VM of the class for live acceptance
- **confidential-device-model** — a confidential guest gets virtio block and virtio net only: no host entropy device, console, guest agent, USB, pass-through, balloon or hot-plug; logs leave over the attested channel — [#4054](../../issues/4054) — blocked: waits on sev-snp (the class marker), and on a confidential VM of the class for live acceptance
- **single-descriptor-services** — every service this project owns is served from its descriptor through the go-qrdb module seam, with no per-transport handler, route table, tool table or permission table here — [#3441](../../issues/3441) — blocked: waits on go-qrdb `module-single-descriptor`, `module-shared-request-policy` and `module-transport-coverage-assert`, on go-quicbaas `single-descriptor-services`, and on row `daemon`
- **single-descriptor-clients** — the SDK and the CLI call every service through its generated client over go-qrdb's connections, with no per-transport client here — [#3442](../../issues/3442) — blocked: waits on go-qrdb `module-client-connections` and `module-embedded-derivation`, on go-quicbaas `single-descriptor-clients`, and on row `daemon`
- **tls13-only** — TLS 1.3 only on every link, from the stack's one constructor through the go-quicbaas SDK; no version setting, no early data, no resumption where a client certificate is checked; the scanner's TLS check back on — [#3471](../../issues/3471), [docs/plans/3471.md](docs/plans/3471.md) — blocked: slices 1 to 3 are open; the rest waits on go-quicbaas `tls13-only`
- **plugin-unit-isolation** — isolation classes `vm` and `confidential-vm` for a plugin unit, supplied to the go-quicbaas plugin manager — [#3452](../../issues/3452) — blocked: waits on `confidential-node` and `platform-extension-points`, on go-quicbaas `plugin-host` and `plugin-admission`
- **pq-everywhere** — the platform's keys are go-xkms keys, its certificates and signatures in the class the policy gives, hybrid by default; the policy passed on from go-quicbaas; no cipher package or algorithm list of its own — [#3955](../../issues/3955), [#3972](../../issues/3972) — blocked: waits on go-quicbaas `pq-everywhere` and go-xkms `pq-x509`
- **platform-configuration** — one configuration system: the platform's keys declared once on its struct, node keys from the file, cluster keys seeded once and then held in the store with their history and rollback; no loader or snapshot store here — [#3455](../../issues/3455) — blocked: waits on go-quicbaas `product-configuration` and go-qrdb `stored-configuration`
- **cluster**, cluster start with one founder — the first control-plane node founds alone and the others join, also while the cluster runs; go-qrdb's RaftOperator adds, promotes and replaces members; the platform's own membership package and its bootstrap, join and leave verbs go — [#4105](../../issues/4105), [docs/plans/4105.md](docs/plans/4105.md) — blocked: slices `membership-package-goes` and `read-only-cluster-service` wait on nothing; the rest waits on go-quicbaas `cluster` (go-quicbaas#4325)
- **sdk-trust-roots** — the go-xkms trust-root store verbs through `sdk/go` — [#3012](../../issues/3012) — open
- **sdk-verifiable-log** — go-qrdb's per-tenant verifiable log through `sdk/go` — [#3013](../../issues/3013) — open
- **sdk-manifest-policy** — the go-xkms manifest, claim registry and policy evaluator through `sdk/go` — [#3014](../../issues/3014) — open
- **sdk-key-release** — go-xkms attested key release with a manifest policy through `sdk/go` — [#3015](../../issues/3015) — open
- **sdk-secure-storage** — the go-quicbaas secure storage service through `sdk/go` and `platformctl secure-storage` — [#3018](../../issues/3018) — open
- **plugin-listener-rate-limit** — the stack's pre-authentication rate limit on a plugin unit's granted port, in the go-quicbaas host's listener — [#3017](../../issues/3017) — open
- **sdk-replication** — go-objstore replication and go-blockstore's replicated provider through `sdk/go` — [#3020](../../issues/3020) — open
- **sdk-placement** — placement with node labels, spread and anti-affinity keys through `sdk/go` — [#3021](../../issues/3021) — open
- **sdk-signed-envelopes** — go-xkms COSE_Sign1 and COSE_Sign envelopes through `sdk/go` — [#3005](../../issues/3005) — open
- **sdk-transparency-log** — the go-xkms transparency-log verbs through `sdk/go` — [#3006](../../issues/3006) — open
- **sdk-capabilities** — a `sdk/go` client for the server's capability list, used by the desktop external account binding view — [#2050](../../issues/2050) — open
- **iam-policy-read-back** — a policy read returns the YAML document the policy was created with — [#3334](../../issues/3334) — open
- **iam-policy-test** — `TestPolicy` answers the decision of the stack's policy engine — [#3335](../../issues/3335) — open
- **vm-network-attach** — attach a running or stopped virtual machine to a further network and detach it, on every transport — [#4115](../../issues/4115) — open
- **sdn-topology** — one read call for hosts, bridges, ports, links and counts, on every transport; the console's topology view draws from it — [#4116](../../issues/4116) — open
- **compute-logs-rest** — the logs of a machine and of a container as a paged REST read; the console stays a gRPC stream — [#4117](../../issues/4117) — open
- **relay-tunnel-ikev2** — the gateway's IPsec tunnels to its transit relays keyed by IKEv2, through the service the overlay has — [#4118](../../issues/4118) — open
- **kms-generate-metadata** — a generated key records its description, tags and owner in the one generate call — [#3337](../../issues/3337) — open
- **tenant-quota-store** — a tenant's platform quotas stored once for the cluster and checked in every create path — [#4112](../../issues/4112) — open
- **reference-standards** — every pinned standard at its publisher's current version, and the implementing packages on that text — [#4104](../../issues/4104) — open

## Future
- **p2p-mode** — a tenant's control plane in a cell hosted by network nodes; design only — [docs/p2p/](docs/p2p/README.md) — open
- **hybrid-mode** — a deployment on its own cluster that publishes records, takes network-facing certificates from the network CA and logs effects; design only — [docs/p2p/](docs/p2p/README.md) — open
- **device-claims** — pre-registration as a logged claim that takes effect when the bound device attests; design only — [docs/p2p/](docs/p2p/README.md) — open
- **signed-configuration** — signed, sequence-numbered device configuration with secrets encrypted to the device key; design only — [docs/p2p/](docs/p2p/README.md) — open
- **command-signatures** — destructive commands refused without the required administrator signatures, checked on the device; design only — [docs/p2p/](docs/p2p/README.md) — open
- **roles-and-score** — node roles on attested capability and a governed rule or seat, acting on the network score; design only — [docs/p2p/](docs/p2p/README.md) — open
- **launch-stages** — each network capability offered only when the governed lists allow it; design only — [docs/p2p/](docs/p2p/README.md) — open
- **content-distribution** — content distribution over the network; no design — [docs/p2p/](docs/p2p/README.md) — open
- **android-ota** — Android and secure OTA updates; design only — [docs/firmware/android.md](docs/firmware/android.md) — open
- **hosted-control-plane** — hosted control plane; not started — [SPEC Features](docs/SPEC.md#features) — open
- **hsm-device-lifecycle** — provisioning and attestation of HSM devices, the NXP FRDM-IMX95-PRO first; not started — [#886](../../issues/886) — open
- **jetson-orin-node** — the NVIDIA Jetson Orin as a robotics compute node; not started — [SPEC Features](docs/SPEC.md#features) — blocked: waits for a borrowed unit

## Dependencies
- Upstream go-quicbaas: pinned v0.12.0-alpha; needed the tag that carries go-xkms#1443 step 3, go-xkms#1442 and the go-quicbaas#1171 re-exports (#720, #682, #688), go-quicbaas#1150 (#175, #232, #412), and the release that composes trusted-firmware's `xkms` adapter after trusted-firmware#28 phases B and C (#771, #772).
- Upstream go-qrdb: an arm64 release, reached through go-quicbaas, for Pi control-plane nodes.
- Upstream go-luks2: pinned v0.2.0-alpha; needed v1.0.0-rc.4 (#746).
- Standards watch: draft-ietf-rats-corim-11, pinned at revision -11, implemented in `pkg/attestation/`; a new revision or its RFC updates [docs/reference/rats/](docs/reference/rats/) and the code.
- Standards watch: draft-ietf-lamps-csr-attestation-30, pinned at revision -30, implemented in `pkg/attestation/` and the enrollment paths (`pkg/device/`, `pkg/webservice/v1/device/`, `pkg/api/daemon/`, `pkg/installer/`, `pkg/firstboot/`); a new revision or its RFC updates [docs/reference/rats/](docs/reference/rats/) and the code.
- Downstream: the go-recountly deployment, the automatethethings.com launch and the P1 staging run wait on Dev complete.
