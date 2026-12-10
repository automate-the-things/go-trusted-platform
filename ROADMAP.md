# go-trusted-platform roadmap

> **Status: REFERENCE** · Owner: Software Department · Last verified: 2026-11-22
> The one roadmap of this repository. [docs/SPEC.md](docs/SPEC.md) specifies the features; this file orders them and names each by its SPEC table name. The issue tracker is the backlog.

## Mission
The trusted-computing platform product and control plane: provisioning, node and workload attestation (Attester and Relying Party), SDN, the `gatewayd` edge gateway, the attestation-gated OCI registry, DNS, tenancy and fleet ops. Layer 5 of the stack: it embeds go-quicbaas as a library and re-exports through `sdk/go` every go-quicbaas service, with the go-qrdb database and go-xkms hardware crypto services beneath it, adding its platform services on top.

## Milestones
- [Dev complete](../../milestone/16) — RC — due 2026-11-23 — 77 open / 107 closed

## Complete
- **barrier** — data at rest behind one encryption layer with init, unseal and seal — [v0.1.0-alpha](../../releases/tag/v0.1.0-alpha) — done
- **bmc** — out-of-band control over IPMI and Redfish with a pinned BMC certificate — [v0.1.0-alpha](../../releases/tag/v0.1.0-alpha) — done
- **ca** — the stack's CA and ACME, re-exported through the go-quicbaas SDK — [v0.1.0-alpha](../../releases/tag/v0.1.0-alpha) — done
- **cluster** — the deployment's one go-qrdb cluster, re-exported through `sdk/go` — [v0.1.0-alpha](../../releases/tag/v0.1.0-alpha) — done
- **compute** — one workload orchestrator over QEMU/KVM, podman and cloud providers — [v0.1.0-alpha](../../releases/tag/v0.1.0-alpha) — done
- **device** — profiles and enrolled devices, checked against each other — [v0.1.0-alpha](../../releases/tag/v0.1.0-alpha) — done
- **dns** — authoritative DNS on CoreDNS, signed with DNSSEC — [v0.1.0-alpha](../../releases/tag/v0.1.0-alpha) — done
- **eab** — ACME External Account Binding for expected machines — [v0.1.0-alpha](../../releases/tag/v0.1.0-alpha) — done
- **health** — per-subsystem health that no hung probe blocks — [v0.1.0-alpha](../../releases/tag/v0.1.0-alpha) — done
- **iam** — the stack's IAM, OIDC and RBAC, re-exported — [v0.1.0-alpha](../../releases/tag/v0.1.0-alpha) — done
- **ima** — Linux IMA provisioned on installed nodes — [v0.1.0-alpha](../../releases/tag/v0.1.0-alpha) — done
- **kms** — keys on TPM, PKCS#11, cloud KMS or software through the stack's key management — [v0.1.0-alpha](../../releases/tag/v0.1.0-alpha) — done
- **ntp** — trustworthy node time — [v0.1.0-alpha](../../releases/tag/v0.1.0-alpha) — done
- **proxy** — an attestation-aware reverse proxy — [v0.1.0-alpha](../../releases/tag/v0.1.0-alpha) — done
- **sdn** — the switch port enforces the zone the device's IDevID decides — [v0.1.0-alpha](../../releases/tag/v0.1.0-alpha) — done
- **secrets** — secret URIs resolved in configuration — [v0.1.0-alpha](../../releases/tag/v0.1.0-alpha) — done
- **security** — rate limiters, input validators and the embedded OPA engine — [v0.1.0-alpha](../../releases/tag/v0.1.0-alpha) — done
- **switch** — switch ports moved between restricted and production networks over SSH — [v0.1.0-alpha](../../releases/tag/v0.1.0-alpha) — done
- **tpm** — one TPM 2.0 surface on six transports — [v0.1.0-alpha](../../releases/tag/v0.1.0-alpha) — done
- **trust** — the platform anchor and the `trust.bootstrap` and `trust.bmc` resolver — [v0.1.0-alpha](../../releases/tag/v0.1.0-alpha) — done
- **vtpm** — one swtpm instance per attestable VM — [v0.1.0-alpha](../../releases/tag/v0.1.0-alpha) — done
- **web** — the control panel served by `platformd` — [v0.1.0-alpha](../../releases/tag/v0.1.0-alpha) — done
- **avr-attestation** — the AVR attestation provider — [PR #700](../../pulls/700) — done
- **sdk-javascript** — the TypeScript SDK for web applications — [v0.1.0-alpha](../../releases/tag/v0.1.0-alpha) — done

## Now
- **ipxe** — Raspberry Pi network boot and bootstrap on real hardware — [#685](../../issues/685) — open
- **gateway** — the network edge replaces the edge routers — [#553](../../issues/553) — open
- **factory-image** — the Raspberry Pi factory image — [#667](../../issues/667) — open
- **firmware** — AVR support on trusted-firmware — [#771](../../issues/771) — open
- **device-enrollment** — AVR enrollment, device registry and gateway relay — [#696](../../issues/696) — open
- **sdk** — the go-quicbaas services in the re-export manifest re-exported, the manifest enforced by an architecture test — [#1690](../../issues/1690) — open
- **vpn** — the attested remote-access VPN: multi-protocol surface, CLI and client agent — [#584](../../issues/584) — open
- **installer** — a booting node authenticates to the control-plane API with its IDevID over mTLS, the install-completion webhook included — [#238](../../issues/238) — open
- **provisioning** — a bare machine becomes a trusted node with no login; PXE state in the deployment datastore — [#2028](../../issues/2028) — open
- **release-readiness** — every test package in a CI stage, each behaviour tested once at the uppermost layer that reaches it — [#2350](../../issues/2350) — open
- **maintenance** — standing row for dependency updates and CI configuration — [#2376](../../issues/2376) — open

## Next
- **bootstrap** — every NBD package behind one build tag, omitted from a client binary that does not use NBD — [#883](../../issues/883) — open
- **installer** — the initrd brings up the WireGuard overlay and attaches the NBD root inside it — [#883](../../issues/883) — open
- **attestation** — the SDK peer verifier replaces the VM verifier and the DevID validator — [#666](../../issues/666) — open
- **auth** — users held in go-quicbaas IAM, no user store of the platform's own; the daemon REST plane authenticates and authorises only through the go-quicbaas SDK (IAM, JWT, WebAuthn, PIV, mTLS, RBAC/ABAC), with no auth model, route guard or token format of its own — [#644](../../issues/644) — open
- **bootstrap** — the FIPS Noise bootstrap listener — [#518](../../issues/518) — open
- **daemon** — MCP refuses anonymous enumeration and every tool has a permission — [#412](../../issues/412) — open
- **daemon** — the platform's API served as a module of the unified node, so one front door authenticates, authorizes and audits platform and plugin surfaces — DC: [SPEC Features](docs/SPEC.md#features) — open
- **installer** — root seal on `luks-root` and offline unseal from the `.tpmpolicy` binding record — [#720](../../issues/720) — blocked: waits on the go-quicbaas tag that carries go-xkms#1443 step 3
- **registry** — the daemon starts the registry with TLS and the attestation gate on and no registry key on disk; the copy is removed when go-quicbaas `oci-registry` lands — [SPEC Features](docs/SPEC.md#features) — open
- **luks** — the LUKS service on a real backend — [#647](../../issues/647) — open
- **policy-engines** — `pkg/sdn/policy` folded into one of the two engines (access → go-qrdb ABAC through the SDK, evidence → OPA) — [docs/sdn/](docs/sdn/) — open
- **policy-engines** — Rego policies held in the datastore and served through the go-quicbaas SDK, with the embedded set as the floor; go-qrdb ABAC answers every access question, OPA every evidence question including image admission and workload compliance — [docs/security/](docs/security/) — open
- **policy-engines** — OPA behind one build tag, so a binary that evaluates no evidence omits it (as the NBD build tag) — [docs/security/](docs/security/) — open
- **tenant** — tenant VRFs and the platform-services VRF — [#721](../../issues/721) — blocked: waits on #709
- **bootstrap** — the seed model with control-plane, gateway and compute templates, the EK policy and EK retrieval through the BMC or the device — [#883](../../issues/883) — open
- **device-enrollment** — enrollment from pre-defined device configurations through enroll-01 and endorse-01, continuously attested — [#883](../../issues/883) — open

## Later
- **gateway-supervisor** — the gateway services as one process each, process-class units under the go-quicbaas node agent, the zebra-role route owner and BGP graceful restart — [#1191](../../issues/1191) — open
- **compute** — one driver contract over local, AWS, GCP and Azure backends, any number in one deployment — DC: [docs/compute/](docs/compute/README.md) — open
- **ima** — the policy measures kernel modules, firmware files, the kexec kernel and itself; list parsing moves to go-xkms — DC: [docs/ima/](docs/ima/README.md) — open
- **vtpm** — the host software TPM reported as the measured-boot tier and refused for a confidential class — DC: [docs/vtpm/](docs/vtpm/README.md) — open
- **proxy** — the manifest path reserved on every route and answered by the proxy — DC: [docs/proxy/](docs/proxy/README.md) — open
- **volume** — go-blockstore volumes on go-qrdb's volume pools, with the trust and workload wiring — [#90](../../issues/90) — open
- **remote-deploy** — remote agent deploy over QUIC, replacing SSH — [#54](../../issues/54) — open
- **pi-node-roles** — control-plane, compute and gateway templates for raspberrypi — [Raspberry Pi templates](configs/platform/templates/dedicated/raspberrypi/README.md) — open
- **ha-raft-template** — the three-node control plane — [configs/platform/templates/README.md](configs/platform/templates/README.md) — open
- **platform-agents** — the infrastructure operations profile: the platform's own agents for trusted computing, provisioning, fleet monitoring and upgrades, on the go-quicbaas profile seam; not started — [SPEC Features](docs/SPEC.md#features) — open
- **public-surface-stability** — every public surface listed with its version and guarded against incompatible change from the version 1 release-candidate freeze; the platform's extension contracts listed at level preview — [SPEC Features](docs/SPEC.md#features) — open
- **p2p-legacy-removal** — the unwired libp2p code, the `platform_p2p` tag and `WITH_P2P`, the DHT IPAM backend and its `dht` name, and the gateway's self-reported reputation, age and uptime gate removed — [docs/p2p/](docs/p2p/README.md) — open
- **sev-snp** — SEV-SNP guest attestation reports appraised as RFC 9334 Evidence, the report and AMD chain verified by go-xkms through the go-quicbaas SDK; fixture, hardware and cloud acceptances; not started — [SPEC Features](docs/SPEC.md#features) — open
- **sev-snp** — SEV-SNP guests through the compute driver contract, on a local QEMU/KVM host or as a cloud confidential VM, with launch measurements bound to the hardware report; not started — [SPEC Features](docs/SPEC.md#features) — open
- **sev-snp** — the SEV-SNP suites on a confidential VM of the class on the project's own host, then as a CI runner; not started — [SPEC Features](docs/SPEC.md#features) — blocked: waits for a host of the class
- **service-vip** — a stable, balanced address and DNS name per service in the tenant's VRF — DC: [docs/service-vip/](docs/service-vip/README.md) — open
- **service-ingress** — HTTP routes declared per service, through gatewayd's reverse proxy with ACME certificates — DC: [docs/service-ingress/](docs/service-ingress/README.md) — open
- **workload-network-policy** — selector policy at each instance's port, default deny, ports admitted on attestation — DC: [docs/workload-network-policy/](docs/workload-network-policy/README.md) — open
- **confidential-node** — a platform node as a tenant-dedicated confidential VM with everything that touches tenant data inside the guest — DC: [docs/confidential-node/](docs/confidential-node/README.md) — open
- **tdx** — Intel TDX confidential guests with the same node lifecycle as sev-snp, evidence-sample acceptance now, live launch hardware blocked; a TDX runtime register and no TPM — DC: [docs/tdx/](docs/tdx/README.md) — open
- **in-guest-vtpm** — a confidential guest's ephemeral TPM inside the guest, endorsed only by the hardware report — DC: [docs/in-guest-vtpm/](docs/in-guest-vtpm/README.md) — blocked: host kernel support upstream
- **measured-direct-boot** — signed kernel, initrd and command line under the launch measurement, with no host-writable variable store — DC: [docs/measured-direct-boot/](docs/measured-direct-boot/README.md) — open
- **confidential-device-model** — a fixed minimal device model; host entropy, consoles, agents, ballooning, hot-plug, sharing, snapshots and migration refused — DC: [docs/confidential-device-model/](docs/confidential-device-model/README.md) — open
- **confidential-recovery** — tenant state recovered by attestation alone, upgrades widened only by logged signed measurements, cold start by custodian quorum — DC: [docs/confidential-recovery/](docs/confidential-recovery/README.md) — open
- **attestation-api** — the auditor bundle: evidence, reference values, verdict and log proofs, checked offline — DC: [docs/attestation-api/](docs/attestation-api/README.md) — open
- **boot-chain-collection** — the firmware event log, IMA list and Secure Boot state collected for the Verifier — DC: [docs/boot-chain-collection/](docs/boot-chain-collection/README.md) — open
- **node-image-reference-values** — signed reference values, provenance and SBOM for every node image release — DC: [docs/node-image-reference-values/](docs/node-image-reference-values/README.md) — open
- **device-firmware-inventory** — device firmware revisions recorded in the launch register — DC: [docs/device-firmware-inventory/](docs/device-firmware-inventory/README.md) — open
- **host-guest-linkage** — the host's layers under a guest: appraised under measured boot, declared under a confidential guest — DC: [docs/host-guest-linkage/](docs/host-guest-linkage/README.md) — open
- **manifest-service** — one current attestation manifest per service, reissued on every change — DC: [docs/manifest-service/](docs/manifest-service/README.md) — open
- **manifest-endpoint** — the manifest served in front of every workload, with fresh challenges — DC: [docs/manifest-endpoint/](docs/manifest-endpoint/README.md) — open
- **manifest-call-enforcement** — connections refused or closed when the peer's manifest fails the caller's policy — DC: [docs/manifest-call-enforcement/](docs/manifest-call-enforcement/README.md) — open
- **manifest-console** — the manifest and its history in the web console — DC: [docs/manifest-console/](docs/manifest-console/README.md) — open
- **manifest-commands** — manifest commands — DC: [docs/manifest-commands/](docs/manifest-commands/README.md) — open
- **declared-claim-schemas** — the registered schemas of declared claims — DC: [docs/declared-claim-schemas/](docs/declared-claim-schemas/README.md) — open
- **descriptor-apply** — platformctl apply, diff and prune over signed native descriptors — DC: [docs/descriptor-apply/](docs/descriptor-apply/README.md) — open
- **platform-services** — every platform service outside the core as a system-tenant unit that restarts on its own, with a plugin manifest and only its grant — DC: [docs/platform-services/](docs/platform-services/README.md) — open
- **core-profile** — `platformd` built and started from the core tag set alone — DC: [docs/core-profile/](docs/core-profile/README.md) — open
- **service-slices** — each platform service outside the core in its own package tree and module — DC: [docs/service-slices/](docs/service-slices/README.md) — open
- **integration-by-service** — integration legs selected and compiled per service — DC: [docs/integration-by-service/](docs/integration-by-service/README.md) — open
- **deployment-modes** — one configuration selects all-in-one, split or units for a node — DC: [docs/deployment-modes/](docs/deployment-modes/README.md) — open
- **seed-bootstrap** — platformctl bootstrap hydrates the control plane with the stack's one signed seed kind — DC: [docs/seed-bootstrap/](docs/seed-bootstrap/README.md) — open
- **seed-trust-measurement** — the seed trust key in the measured boot configuration and the reference values — DC: [docs/seed-trust-measurement/](docs/seed-trust-measurement/README.md) — open
- **platform-writer-class** — every platform object records one writer class and refuses a change from another — DC: [docs/platform-writer-class/](docs/platform-writer-class/README.md) — open
- **platform-iac-contract** — every platform object kind meets the infrastructure-as-code contract on every transport and in the SDK — DC: [docs/platform-iac-contract/](docs/platform-iac-contract/README.md) — open
- **platform-provider-seam** — the SDK surface the platform's OpenTofu provider consumes — DC: [docs/platform-provider-seam/](docs/platform-provider-seam/README.md) — open
- **tenant-isolation-class** — two tenant isolation classes: confined to a serving set on the shared network, or a dedicated cluster — DC: [docs/tenant-isolation-class/](docs/tenant-isolation-class/README.md) — open
- **kubernetes-commands** — the `platformctl kube` command group behind the `kubernetes` tag, with no Kubernetes module linked into `platformctl` — DC: [docs/kubernetes-commands/](docs/kubernetes-commands/README.md) — open
- **kubernetes-manifest** — a Pod's manifest and manifest policy — DC: [docs/kubernetes-manifest/](docs/kubernetes-manifest/README.md) — open
- **kubernetes-assess** — platformctl kube assess: per-object classification and an image report — DC: [docs/kubernetes-assess/](docs/kubernetes-assess/README.md) — open
- **kubernetes-import** — platformctl kube import: documented kinds to native descriptors — DC: [docs/kubernetes-import/](docs/kubernetes-import/README.md) — open
- **kubernetes-network** — Pod and service ranges from the tenant's IPAM, routed by the SDN with no CNI plugin or kube-proxy — DC: [docs/kubernetes-network/](docs/kubernetes-network/README.md) — open
- **kubernetes-dns** — the cluster zone served by the platform DNS — DC: [docs/kubernetes-dns/](docs/kubernetes-dns/README.md) — open
- **kubernetes-api** — the tenant's unmodified upstream control plane, with every Pod realised as a unit instance — DC: [docs/kubernetes-api/](docs/kubernetes-api/README.md) — open
- **kubernetes-controllers** — thin watchers that map Kubernetes objects onto the platform's own rows — DC: [docs/kubernetes-controllers/](docs/kubernetes-controllers/README.md) — open
- **kubernetes-compatibility** — the published kind matrix, chart corpus result and end-to-end pass list — DC: [docs/kubernetes-compatibility/](docs/kubernetes-compatibility/README.md) — open
- **kubernetes-node-image** — a signed node image per supported minor, with attested join and no bootstrap token — DC: [docs/kubernetes-node-image/](docs/kubernetes-node-image/README.md) — open
- **kubernetes-cluster** — create, scale and delete a tenant's cluster on its own control nodes — DC: [docs/kubernetes-cluster/](docs/kubernetes-cluster/README.md) — open
- **kubernetes-csi** — a CSI facade over platform volumes, opened as LUKS2 inside the guest — DC: [docs/kubernetes-csi/](docs/kubernetes-csi/README.md) — open
- **kubernetes-upgrade** — control-plane upgrades as releases, nodes replaced, version skew refused — DC: [docs/kubernetes-upgrade/](docs/kubernetes-upgrade/README.md) — open
- **kubernetes-conformance** — the upstream Kubernetes conformance suite run per supported minor in a scheduled job, results published as evidence — DC: [docs/kubernetes-conformance/](docs/kubernetes-conformance/README.md) — open
- **platform-extension-points** — the platform's extension points registered with the go-quicbaas extension host; no loader, registry or grant store of its own — DC: [docs/platform-extension-points/](docs/platform-extension-points/README.md) — open
- **platform-kinds** — the platform's object kinds served through the kind registry — DC: [docs/platform-kinds/](docs/platform-kinds/README.md) — open
- **compute-provider-seam** — one driver contract for every compute backend, registered through the SDK — DC: [docs/compute-provider-seam/](docs/compute-provider-seam/README.md) — open
- **compute-conformance** — the exported suite every compute backend passes — DC: [docs/compute-conformance/](docs/compute-conformance/README.md) — open
- **compute-provider-instances** — any number of named compute backends in one deployment — DC: [docs/compute-provider-instances/](docs/compute-provider-instances/README.md) — open
- **compute-local** — QEMU/KVM and containers as backends of provider local — DC: [docs/compute-local/](docs/compute-local/README.md) — open
- **compute-aws** — the EC2 backend under the driver contract — DC: [docs/compute-aws/](docs/compute-aws/README.md) — open
- **compute-gcp** — the Compute Engine backend under the driver contract — DC: [docs/compute-gcp/](docs/compute-gcp/README.md) — open
- **compute-azure** — the Azure backend under the driver contract — DC: [docs/compute-azure/](docs/compute-azure/README.md) — open
- **cloud-seed-delivery** — the signed seed through a provider's user-data channel, with a serial against replay — DC: [docs/cloud-seed-delivery/](docs/cloud-seed-delivery/README.md) — open
- **cloud-node-image** — the node image as each provider's image format — DC: [docs/cloud-node-image/](docs/cloud-node-image/README.md) — open
- **cloud-confidential-class** — confidential classes mapped to provider instances, with firmware owner and register class — DC: [docs/cloud-confidential-class/](docs/cloud-confidential-class/README.md) — open
- **cloud-confidential-ci** — confidential suites on provider instances, only with an account and a spend ceiling configured — DC: [docs/cloud-confidential-ci/](docs/cloud-confidential-ci/README.md) — open
- **cloud-node-network** — the platform overlay and tenant VRFs over a provider network — DC: [docs/cloud-node-network/](docs/cloud-node-network/README.md) — open
- **cloud-load-balancer** — pass-through provider load balancers in front of the gateway — DC: [docs/cloud-load-balancer/](docs/cloud-load-balancer/README.md) — open
- **dns-provider** — the platform's delegation and address records published to a provider's zone — DC: [docs/dns-provider/](docs/dns-provider/README.md) — open
- **cloud-placement-labels** — provider, region, zone and instance family as endorsed placement labels — DC: [docs/cloud-placement-labels/](docs/cloud-placement-labels/README.md) — open
- **cloud-quota** — provider quota read before create, cost metadata as stated attributes — DC: [docs/cloud-quota/](docs/cloud-quota/README.md) — open
- **network-function-units** — a plugin unit as a port in a policy-declared service chain, seeing only the traffic steered to it — DC: [docs/network-function-units/](docs/network-function-units/README.md) — open
- **plugin-console** — a plugin's console panel in a sandboxed frame limited to its routes — DC: [docs/plugin-console/](docs/plugin-console/README.md) — open
- **plugin-commands** — plugin command tables rendered in `platformctl` — DC: [docs/plugin-commands/](docs/plugin-commands/README.md) — open
- **pq-everywhere** — every cryptographic choice an identifier from the allowed set, post-quantum and hybrid included — DC: [docs/pq-everywhere/](docs/pq-everywhere/README.md) — open
- **pq-manifest-classes** — the algorithm class of every signature and key establishment in the manifest — DC: [docs/pq-manifest-classes/](docs/pq-manifest-classes/README.md) — open

## Future
- **device-claims** — pre-registration as a logged claim that takes effect when the bound device attests; design only — [docs/p2p/](docs/p2p/README.md) — open
- **signed-configuration** — signed, sequence-numbered device configuration with secrets encrypted to the device key; design only — [docs/p2p/](docs/p2p/README.md) — open
- **command-signatures** — destructive commands refused without the required administrator signatures, checked on the device; design only — [docs/p2p/](docs/p2p/README.md) — open
- **content-distribution** — content distribution over the network; no design — [docs/p2p/](docs/p2p/README.md) — open
- **android-ota** — Android and secure OTA updates; design only — [docs/firmware/android.md](docs/firmware/android.md) — open
- **hosted-control-plane** — hosted control plane; not started — [SPEC Features](docs/SPEC.md#features) — open
- **hsm-device-lifecycle** — provisioning and attestation of HSM devices, the NXP FRDM-IMX95-PRO first; not started — [#884](../../issues/884) — open
- **jetson-orin-node** — the NVIDIA Jetson Orin as a robotics compute node; not started — [SPEC Features](docs/SPEC.md#features) — blocked: waits for a borrowed unit

## Dependencies
- Upstream go-quicbaas: pinned v0.12.0-alpha; needed the tag that carries [go-xkms#1443](../../../go-xkms/issues/1443) step 3, [go-xkms#1442](../../../go-xkms/issues/1442) and the [go-quicbaas#1171](../../../go-quicbaas/issues/1171) re-exports (#720, #682, #688), [go-quicbaas#1150](../../../go-quicbaas/issues/1150) (#175, #232, #412), and the release that composes trusted-firmware's `xkms` adapter after [trusted-firmware#28](../../../trusted-firmware/issues/28) phases B and C (#771, #772).
- Upstream go-qrdb: an arm64 release, reached through go-quicbaas, for Pi control-plane nodes.
- Upstream go-luks2: pinned v0.2.0-alpha; needed v1.0.0-rc.2 (#746).
- Standards watch: draft-ietf-rats-corim-11, pinned at revision -11, implemented in `pkg/attestation/`; a new revision or its RFC updates [docs/reference/rats/](docs/reference/rats/) and the code.
- Standards watch: draft-ietf-lamps-csr-attestation-30, pinned at revision -30, implemented in `pkg/attestation/` and the enrollment paths (`pkg/device/`, `pkg/webservice/v1/device/`, `pkg/api/daemon/`, `pkg/installer/`, `pkg/firstboot/`); a new revision or its RFC updates [docs/reference/rats/](docs/reference/rats/) and the code.
- Downstream: the go-recountly deployment, the automatethethings.com launch and the P1 staging run wait on Dev complete.
