# Workloads and Kubernetes on the trusted platform: architecture

> **Status: NORMATIVE** · Scope: the workload model across the stack, the Kubernetes entry paths and the platform's workload-hosting role on the peer-to-peer network; SPEC rows listed in [§17](#17-spec-rows) · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.
> The rows it specifies are `planned` or `in progress` in each project's SPEC: all of it is Dev complete scope, and each project's SPEC is the contract for its rows.

## 1. The shape

The platform runs one workload primitive, the **unit**, and puts three drivers on it.

A unit is one sandbox (one address, one identity, one shared network namespace) holding one or more containers. It is admitted by signed policy, measured at start, attached to the SDN in its tenant's VRF, and given its identity, secrets and volume keys only against attestation evidence. The unit lives in go-quicbaas; the platform places, connects, exposes and attests it.

The three ways in are drivers of that one primitive, not three stacks:

1. **Native.** The go-quicbaas service descriptor and its rollout controller create units.
2. **Kubernetes manifests and API.** Both parts are plugin `quicbaas.kube`, an optional sandboxed plugin of go-quicbaas. (a) Its import command turns manifests and rendered Helm charts into native descriptors. (b) An **API-compatible front** (the API front below): an unmodified upstream `kube-apiserver`, `kube-controller-manager` and `kube-scheduler` per tenant, backed by the tenant's go-qrdb database, with the plugin's provider that realises every Pod as a unit on a virtual node. `kubectl`, Helm and GitOps tools work; the tenant manages no nodes. It is a compatibility tier: it is described as compatible, never as conformant.
3. **Full upstream Kubernetes.** The unmodified upstream `kubelet` on the tenant's confidential nodes, with its `containerRuntimeEndpoint` configuration field set to the CRI endpoint served by the go-quicbaas node agent, so every container the kubelet starts is a unit container. The control plane is the same as in 2(b). A conformance run applies only to this path: full Kubernetes on kubelet nodes.

Full Kubernetes is offered only with the go-quicbaas CRI endpoint. A node image with another container runtime is never offered: the cluster could then start a container the tenant's signed policy does not admit, and no workload would be attested.

The platform's own services never deploy through Kubernetes. Kubernetes is something a tenant runs on the platform or migrates from.

## 2. The unit model

| Concept | Definition |
|---|---|
| Service | A signed descriptor in the tenant's store. It names a namespace, a unit template, a scale, a rollout strategy, placement, exposure and policy references |
| Namespace | A grouping inside a tenant. A name is `<name>.<namespace>`; the default namespace is `default`. The workload identity is `spiffe://<tenant>/svc/<name>.<namespace>`: one path segment |
| Unit template | An ordered list of containers, each with a role (`main`, `init`, `sidecar`), an image digest, command, environment, resources, probes and mounts; volumes; an isolation class (`node` or `confidential-vm`) |
| Release | The signed, immutable unit template with its policy, reference values and provenance |
| Instance | One running unit, with a record of its own: ordinal, node, release generation, address, identity certificate and launch measurements |
| Scale | A replica count, or one instance per node matching a selector. The instances of a service form one placement group |
| Rollout | One controller over the rollout `Strategy` interface, acting on sets of instances by release generation. The A/B switch is the case of two generations; a rolling strategy is another strategy on the same interface |
| Job | A unit that runs to completion, with completions, parallelism and a retry limit; a schedule binds it to the scheduler |

### 2.1 The core and the platform's own services

A small core cannot be a unit, because units depend on it: the node agent, the store, key release and identity issuance, and the service-plane controller with its authorizing API.

Every other service of the platform and of go-quicbaas is a system-tenant unit: started, measured, identified and restarted like a tenant's workload, by the one supervisor in the go-quicbaas node agent (go-quicbaas `unit-supervision`, `static-units`, `system-units`; `platform-services`). A unit's class is `process` (a signed binary run as a host process under its signed policy) or `container`, and its isolation class may be `confidential-vm`. Each service outside the core ships a plugin manifest in a signed package whose publisher is read from the signature, and calls the host under its own principal in every mode ([§18](#18-managed-services-as-plugins)). The platform has no supervisor of its own (`gateway-supervisor`).

One configuration selects a node's mode (`deployment-modes`):

| Mode | Shape | Independent restart |
|---|---|---|
| All-in-one | One binary, services as in-process modules | No |
| Split | The same multi-call binary run once per service under the node agent | Yes |
| Units | Each service a signed image run as a container unit, placed on any node | Yes, with rollout |

## 3. Layers

```
 ENTRY PATHS (all per tenant, all inside the tenant's boundary)

  (1) native                (2a) import            (2b) API front               (3) full Kubernetes
  quicbaas / platformctl    plugin quicbaas.kube   kubectl / Helm / GitOps      kubectl / Helm / GitOps
  / SDK, signed descriptor  assess | import        -> kube-apiserver*           -> kube-apiserver*
        |                         |                   kube-controller-manager*     kube-controller-manager*
        |                   translates to             kube-scheduler*              kube-scheduler*
        |                   native descriptors        plugin's provider            upstream kubelet* per node
        |                         |                                                -> CRI endpoint
        v                         v                         |                           |
 +--------------------------------------------------------------------------------------------------+
 | L5 go-trusted-platform                                                                           |
 |   SDN (OVS/OpenFlow, tenant VRF, EVPN/VXLAN) . service address + east-west balancing . policy    |
 |   gatewayd (load balancer, reverse proxy, BGP, tunnels) . DNS . node lifecycle, images,          |
 |   attested join . confidential VMs (SEV-SNP, TDX) . volumes . attestation API                    |
 |   Full Kubernetes: node image, cluster lifecycle, in-guest network, CSI facade, upgrades         |
 +--------------------------------------------------------------------------------------------------+
        | embeds (SDK only)
 +--------------------------------------------------------------------------------------------------+
 | L4 go-quicbaas                                                                                   |
 |   SERVICE PLANE: service descriptor -> Release -> unit instances . one rollout controller        |
 |   placement engine . service registry . policy engine . OCI registry . scheduler (jobs)          |
 |   NODE AGENT: container runtime (in-process) . sandbox . measured launch                         |
 |               CRI endpoint (full Kubernetes only) . volume attach . launch register              |
 |               default network path, replaced by the SDN of L5 where the platform is present      |
 |   PLUGINS (optional, sandboxed, own repositories): quicbaas.kube (assess, import, API front      |
 |               with its provider and controllers) . quicbaas.delivery (sign and apply a release)  |
 +--------------------------------------------------------------------------------------------------+
        | embeds (SDK only)
 +-----------------------------------------------+   +----------------------------------------------+
 | L3 go-xkms                                    |   | L2 go-qrdb                                   |
 |   Verifier . reference values . CA / ACME     |==>|   per-tenant isolated stores (own Raft group)|
 |   workload identity . image signing           |   |   MVCC, watch, leases . etcd v3 listener     |
 |   transparency log . KMS . attested key       |   |   verifiable log . barrier, tenant DEK       |
 |   release . Kubernetes PKI, KMS v2 plugin,    |   |   volume pools . RBAC/ABAC decision point    |
 |   token signer                                |   |                                              |
 +-----------------------------------------------+   +----------------------------------------------+
                                                       | L1 go-quicraft: Raft over QUIC, mTLS,
                                                       |    post-quantum hybrid key exchange
 HARDWARE ROOTS: TPM 2.0 (bare metal) . SEV-SNP / TDX (confidential VMs) . TrustZone, DICE, firmware TPM
 Below go-xkms: go-enclave (protected memory, confinement detection), go-luks2 (LUKS2)

  *  unmodified upstream binaries, run as measured units
```

Every arrow down goes through the lower layer's Go SDK only. The platform reaches go-xkms and go-qrdb only through go-quicbaas. go-quicbaas embeds go-xkms and go-qrdb, and no layer is reached as a cluster of its own (the project owner's decision, company ruling 2431). The confidential-VM attester and key protector are go-xkms code; go-enclave supplies protected memory and tells a process whether it runs inside a hardware boundary.

The boundary between the top two layers: go-quicbaas runs workloads on the nodes and the network it is given; the platform makes and attests the nodes and the network. A workload feature that works on ordinary hosts with no SDN, no virtual machine and no hardware management is go-quicbaas's, or a plugin's of it.

Kubernetes-specific code sits in five places: etcd semantics in go-qrdb; the Kubernetes certificate profiles, KMS v2 plugin, token signer and pod-certificate signer in go-xkms; the CRI endpoint in the go-quicbaas node agent; manifest reading, the API front's provider and the controllers in plugin `quicbaas.kube`, a sandboxed plugin of go-quicbaas in its own repository; the full-cluster parts (node image, cluster lifecycle, in-guest network, CSI facade, upgrade, conformance) in this repository. Each is in a nested module, a separate binary or a sandboxed plugin, so no daemon (`platformd`, `quicbaasd`, `xkmsd`) links a `k8s.io` module.

## 4. Trust model

### 4.1 Roles

Roles follow the RATS architecture (RFC 9334). Key release and certificate issuance use the background-check model: the caller sends evidence to go-xkms, which appraises it and decides in one call. The stored attestation result then serves as a passport for later calls inside its validity. The protocol is the evidence and key-release protocol (go-xkms `docs/attested-key-release/engineering.md`).

| Role | Who |
|---|---|
| Attester | The node agent on each node, through the launch register seam (go-quicbaas `measured-launch`, `measurement-register`); inside a confidential VM the evidence, an SEV-SNP report or a TDX quote, is produced inside the guest |
| Verifier | go-xkms: appraisal against endorsements and signed CoRIM reference values, per tenant |
| Evidence | By hardware class. A class is a value from go-xkms's registry of evidence formats; a new hardware platform is a new registered format with its trust anchor and reference values, with no change to a record format or to the protocol. The shipped entries: a TPM quote with its event log (`tpm`); an SEV-SNP report, with a vTPM quote only when the report binds the vTPM key (`sev-snp`); a TDX quote with its runtime registers (`tdx`); a DICE chain with UCCS claims for devices (`trustzone` and microcontroller classes). With each goes the node measurement log. Devices, TPM nodes and confidential VMs share the enrollment protocol and the Verifier; each class has its own evidence format |
| Endorsements | Vendor and manufacturer chains (TPM EK and IDevID, AMD and Intel chains, DICE roots) in go-xkms's purpose-classified root store, per tenant |
| Reference values | Signed CoRIM documents in go-xkms's reference-values store, per tenant, replicated in go-qrdb, signed by the tenant's release signing key. Node-image values come from the platform's image pipeline; release values from the build that produced the image |
| Attestation results | Stored by go-xkms; consumed by go-quicbaas for admission and by the SDN for port admission |
| Relying parties | go-xkms when it releases a key or issues a certificate; the SDN when it admits a port; the tenant's auditor through the attestation API |

### 4.2 What is measured

| Layer | Measured into | By |
|---|---|---|
| Bare-metal node: firmware, bootloader, kernel image, IMA | TPM PCRs; the root disk key is sealed to the TPM policy | the platform installer, `ima` |
| Confidential VM: guest firmware, kernel, initrd, command line, node image root hash | The SNP launch measurement or the TDX MRTD and RTMRs, signed by the CPU vendor's key; the host is outside the trusted base | `sev-snp`, `tdx`, `confidential-node` |
| ARM device: boot chain and application | DICE layers and UCCS claims. A device whose boot chain extends no register, as on the reference board, attests its identity through a firmware TPM endorsed after an attestation by its hardware root (go-xkms `hardware-root-endorsement`), not a boot record | trusted-firmware, trusted-imx95 |
| Each container start: image digest, configuration digest, launch policy digest, trust label | The node measurement log and the launch register named by the constant `MeasurementPCRDefault` (go-quicbaas `pkg/orchestration`): one register and one implementation per node. The platform records container launches only through it. Inside a confidential VM the register is one the guest owns (an SNP-bound vTPM or a TDX runtime register, go-quicbaas `measurement-register`); the host's software TPM does not count | go-quicbaas `measured-launch` |
| Policy exceptions (an audited allow-unsigned grant, a privileged class) | The same log, so the exception is in the evidence | go-quicbaas `measured-launch` |

The log is append-only for the life of the boot. Evidence from a node states everything the node has started since it booted, not only what runs now.

### 4.3 What is attested to whom

- A node attests to go-xkms before it joins: no bootstrap token, no shared secret. Its identity certificate is issued through ACME after appraisal. Every node of the cluster, one that holds a tenant's keys included, gets its node certificate this way (go-xkms `attested-cluster-join`).
- A confidential guest's evidence is produced inside the guest. A quote the host takes from a guest's software TPM is refused for a confidential node.
- A unit is attested by its node: the node agent, itself part of the measured node image, records the unit's launch measurement and presents node evidence whose log contains it. A unit is as trustworthy as the node image and the log; it is hardware-isolated on its own only when it has its own confidential VM ([§4.5](#45-isolation-per-node-confidential-vms-by-default)).
- The tenant's auditor fetches the evidence, the reference values it was appraised against, the verdict and the transparency-log proofs, and verifies them offline with the open-source verifier (`attestation-api`).

### 4.4 Key release on evidence

go-xkms releases keys to a remote attester against appraised evidence (go-xkms `attested-key-release`).

| Key | Released to | Condition |
|---|---|---|
| Node identity certificate | The node | Appraisal of the node's evidence against the tenant's reference values; renewal re-appraises |
| Unit identity (short-lived x509-SVID) | The node agent, for one unit instance | The node's current attestation result is affirming and its log holds that release's launch measurement; the certificate references the attestation result |
| A secret a unit references | That unit instance | The same condition, and the secret's release policy names the service identity |
| A volume credential (LUKS2 keyslot) | The node agent of the node that mounts the volume, opened inside the guest (go-xkms `luks-key-release`) | The same condition, and the volume's release policy; the host and the storage layer hold ciphertext and the LUKS2 header |
| An image layer key | The node agent pulling the image | The same condition, and the image's release policy ([§9](#9-encrypted-images-with-in-guest-pull)) |
| Kubernetes cluster keys (CA, service-account signer, pod-certificate signer, secrets-encryption key) | Never released: they stay in go-xkms and are used through signing, the KMS v2 plugin, the external service-account signer and the pod-certificate signer | Caller identity of the tenant's control-plane units |
| A tenant store's barrier key on a confidential node | The node, which initialises its own key from the signed init statement; no member hands a key to another | A key held in go-xkms is released on node appraisal; sealing to the guest measurement is a node-local cache only ([§4.8](#48-recovery)) |

A release policy can also require that the node's log holds no policy exception since boot (no unsigned image, no privileged class). That gives the tenant a per-key answer to "what else has run next to my workload".

A released key is wrapped to a public key the evidence binds and is unwrapped into protected memory. On a confidential node the node agent and the embedded key and data services refuse to request or hold a released key unless go-enclave's confinement check reports that the process runs inside the hardware boundary.

### 4.5 Isolation: per-node confidential VMs by default

The default for native units and for Pods is **one confidential VM per node, shared by tenants**. A tenant whose isolation settings ask for a node of its own gets one, and then no other tenant's unit runs there (the project owner's decisions, company rulings 2396 and 2397). That tenant may be the system tenant: its store and the platform's own units then run in confidential VMs of their own, closed to the host and to every customer tenant. A per-unit confidential VM is the `confidential-vm` isolation class on the same unit model, behind a sandbox-provider seam (go-quicbaas `unit-isolation`); the descriptor carries the class. A node is a local QEMU/KVM guest or a cloud confidential VM instance.

A deployment need not have confidential nodes (the project owner's decision, company ruling 2397). The units of a tenant that asks for nothing then run on a standard node, which tenants share as well, and a tenant's own go-quicbaas node can be a container there. Decided under company ruling 2306:

- **The default falls back and says so.** A unit is placed on a confidential node when one can take it, and on a standard node when none can. The status of the service and the manifest name the platform class of its node, or show that it has none.
- **A tenant's own requirement does not fall back.** Where its signed settings ask for a confidential node and none can take the unit, the deploy is refused with an error that names the class (go-quicbaas `unit-node-tenancy`). The tenant can choose the standard kind instead.
- **A unit is not moved between the two on its own.** Its next placement asks again.
- **On a node of another provider the consumer says so first.** On the letstrust.net network a unit is placed on a provider's standard node only where the consumer's own setting allows it, off by default, and never because no confidential node is free. The manifest then says that the provider could read the unit's memory (the project owner's decision, company ruling 2471).

| | Per-node CVM (default) | Per-unit CVM (`confidential-vm` class) |
|---|---|---|
| Provider or host operator excluded | yes | yes |
| Other tenants excluded | by the kernel of the node; by hardware on a node of the tenant's own | yes, by hardware |
| The tenant's own cluster administrator excluded | no: bounded by signed policy | yes, for that unit |
| Units isolated from each other | kernel namespaces | hardware |
| Per-workload evidence | yes: launch measurement in a guest-rooted log | yes: the unit's own launch measurement |
| Key release bound to workload evidence | yes | yes |
| Cost | one guest per node | one guest per unit, in memory and start time |
| Kubernetes semantics | complete | node-level features (host paths, host access for DaemonSets) lost |

On a node, confidential or not, two tenants may have their stores open and their units running at the same time; that is the default (go-quicbaas `unit-node-tenancy` for units). Each tenant's keys are released for that tenant's own store and units only, never to the system tenant or to another tenant. A tenant that must be kept apart says so in its own signed placement policy, with `dedicated_node` (go-qrdb `serving-set-placement`), and takes one of these forms:

| Form | How it is asked for | What it keeps out |
|---|---|---|
| A standard node of its own | `dedicated_node` in the tenant's policy | every other tenant's stores, keys and units, the system tenant's stores and keys included |
| A container on that node | The same, with units of class `node`; the tenant's own go-quicbaas node may itself be a measured container (go-quicbaas `tenant-node-container`) | the same. The node's operator is not kept out |
| A confidential VM of its own | The same, with `require_attestation` and a selector on the platform class | every other tenant, the host and its operator |
| A container inside that confidential VM | The line above, with units of class `node` on it; or the class `confidential-vm` for one unit | the same, with the hardware, the confidential VM and the container in one manifest, which says whether the host under it is `declared` or `verified` (`host-guest-linkage`) |

In a cluster a dedicated node does not hold the system tenant's home either, once that home is a store of its own; a standalone node keeps it, since there is no other node. A dedicated node still holds what every node of the cluster holds of a tenant, the residual list of [§6.5](#65-where-a-tenants-control-plane-and-datastore-run). The node names its tenant in its own measured configuration too (`tenant.dedicated_to`), so its evidence shows for whom it runs.

Rejected: per-unit CVMs as the default (cost, and lost Kubernetes semantics, for a threat, the tenant's own administrator, that signed policy already bounds); a confidential node for each tenant that has not asked for one (one guest for each tenant and node). A confidential node that tenants share is the default: the host stays shut out for every tenant, and a tenant that must not share a kernel with others asks for a node of its own.

A node carries attested attributes: platform class (a value from the registry of evidence formats, [§4.1](#41-roles)), processor generation and firmware (TCB) level, written by the Verifier from the node's evidence, never by the node. A native descriptor constrains placement on them through placement constraints. Because placement alone is advisory, the workload's key-release policy names the platform class too, and that is what binds. A Pod uses a node selector on the same labels, or a runtime class per TEE type. SEV-SNP is the first confidential class (`sev-snp`); TDX follows as its own row (`tdx`).

Confidential nodes are never live-migrated. A host is drained and its nodes are replaced by freshly attested ones. Live migration would add a migration agent to the trusted base and move sealed state before the tenant's Verifier has appraised the destination; replicated units and Raft groups make replacement cheap, and recovery ([§4.8](#48-recovery)) is then the only path. The platform's VM migration verb is refused for confidential nodes.

### 4.6 Claims and non-claims

What stays untrusted, and what bounds it:

- **Upstream control-plane code.** A flaw in `kube-apiserver` can corrupt that cluster's state. Bound: the cluster is one tenant's; its datastore, keys, CA, VRF and nodes are that tenant's, and nothing it does reaches another tenant or the system tenant.
- **The cluster administrator.** Can create any Kubernetes object. Bound: the launch policy is a signed document held outside the Kubernetes API; a Pod whose image the policy does not admit never starts, whatever Kubernetes RBAC says. `exec`, `attach` and port-forward go through the node agent and are gated by the same policy. Kubernetes Secret objects stay readable by a cluster administrator: the KMS v2 plugin protects them at rest only. A secret that must be hidden from the administrator is not a Kubernetes Secret; go-xkms releases it to the unit at start through a volume.
- **The shared node kernel.** Containers on a node share it. A kernel escape gives the attacker the keys already released to that node. The log before the escape stays truthful; nothing after it is trusted until the node is replaced. On a node that tenants share, that includes the keys of the other tenants' units there. Bound: a tenant's isolation settings can ask for nodes of its own ([§4.5](#45-isolation-per-node-confidential-vms-by-default)), nodes are cheap to replace, and the per-unit class exists for workloads that need more.

The claim for full Kubernetes on the platform, and the only one made:

> Unmodified upstream Kubernetes binaries. Every container the cluster starts is admitted by the tenant's signed policy and recorded in hardware-rooted evidence; identities, secrets and volume keys are released only against that evidence; the provider cannot read the tenant's memory, disks or cluster state; the cluster's CA, token-signing and encryption keys never leave go-xkms.

Not claimed on any path: that the upstream control plane is verified code; that a cluster administrator is excluded; that a volume's blocks are protected against modification by whoever holds the storage, except where go-luks2 `integrity` is enabled ([§5.2](#52-storage)); that a block or a volume put back to an older state is detected, under any mode.

The API-compatible front is a compatibility tier: it is described as **compatible**, never as conformant, and its evidence is the published matrix, chart corpus and end-to-end pass list ([§6.3](#63-api-front)). Its nodes are virtual, so a conformance run does not apply to it. A conformance run applies only to full Kubernetes on kubelet nodes, and the only statement made about that path is the published result of a passing run (`kubernetes-conformance`). No certification is sought or claimed for any path.

A node without confidential hardware is attested, not confidential, and is never called confidential.

### 4.7 The five properties

| Property | What provides it | Limit |
|---|---|---|
| Confidentiality | In use: the confidential VM (SEV-SNP, TDX). At rest: the go-qrdb tenant barrier and DEK, LUKS2 volumes opened in the guest. In transit: go-quicraft QUIC with mutual TLS, encrypted node tunnels, SVID mutual TLS | Only on confidential hardware |
| Integrity | Measured boot and launch measurement, signed images with provenance, default-deny launch policy, signed policy documents, the transparency log | The shared node kernel ([§4.6](#46-claims-and-non-claims)). A volume whose integrity mode is set to none is confidential only ([§5.2](#52-storage)) |
| Availability | Raft groups over three or more nodes on different hosts, replicas with anti-affinity, a second gateway | A host can always stop a guest: availability is a service level backed by replication, never a cryptographic claim |
| Attestability | Node evidence to the tenant's Verifier, per-unit launch measurements, the auditor bundle | A unit is attested through its node unless it has its own guest |
| Recoverability | [§4.8](#48-recovery) | |

### 4.8 Recovery

Sealed state survives node loss, host change and upgrade without widening who can unseal it.

- Sealing to one TEE identity (a key derived from the guest measurement) is bound to one processor and one image measurement. It survives a restart on the same host and nothing else. It is used only as a node-local cache protector, never as the only copy of a key.
- The durable rule is a go-xkms release policy: a state key (tenant barrier key, volume key) is wrapped under a tenant key that rests only on the nodes of the tenant's serving set, and is released by the go-xkms of those nodes to any node whose fresh evidence matches the tenant's signed reference values. The parties that can unseal are fixed by two things only, the tenant's reference-value signing key and the vendor endorsement chain, and do not change when a node dies or a host is replaced. For a volume the released secret is a keyslot credential: revoking or rotating it is a keyslot operation, and the volume key itself changes in place only with go-luks2 `online-key-rotation`.
- **Node loss.** A replacement node boots the same image, attests, and either takes state from its Raft group or re-attaches the volume and is released its key.
- **Upgrade.** The new image's reference values are signed by the tenant's release key, and the signing is in the transparency log before any node of that image is released a key. An upgrade widens the set by exactly one logged, tenant-signed measurement; the old one is retired the same way.
- **A joining data node.** It initialises its own barrier key from the signed init statement; no live member hands a key over. A node enters a tenant's serving set only while it is admitted on its attestation result, and a key held in go-xkms is released to it on appraisal (go-qrdb `serving-set-placement`).
- **The tenant's keys.** They rest only on the nodes of its serving set. A node that joins the set gets its node certificate only after its evidence is appraised and unseals its own barrier with a released key (go-xkms `attested-cluster-join`). After the loss of every node of the set there is no member left that can release them: a cold start needs the tenant's custodian quorum (Shamir custody, with shares on the custodians' hardware factors or a tenant-held HSM appliance). The provider is in neither path.

Rejected: a provider-held recovery key (it widens the set to the provider); moving sealed state by exporting keys to a destination before it attests.

### 4.9 Cryptographic agility

No row and no contract fixes an algorithm. Every cryptographic choice is an identified parameter carried in the message or record it protects: the key wrap and cipher for key release and image layer keys, the hash for evidence binding and measurement logs, the signature scheme for descriptors, policy documents, seeds, capability and usage records, certificate key types, and a volume's cipher and integrity mode. The rules (identifiers, the allowed set as narrowed by operator and tenant policy and by FIPS mode, defaults, downgrade protection, retirement) are the cryptographic agility contract (go-xkms `docs/crypto-agility/engineering.md`); this page and the platform's rows cite it and state a default only.

## 5. Network, storage and identity: one engine each

### 5.1 Network

- **Addressing.** Every unit instance, native or Pod, gets one address from the tenant's IPAM in the tenant's VRF, attached as an OVS port by the node agent's sandbox step through the go-quicbaas `SandboxNetworkAttacher` seam, which the platform implements. A port is attached by tenant network, never by VLAN, and a port whose policy flows fail to install is removed. A namespace may have its own range. There is no overlay inside the platform's EVPN/VXLAN overlay. (`kubernetes-network`)
- **Service address.** A stable virtual address per service in the tenant VRF, balanced over ready instances by OpenFlow on each node, with endpoints from the service registry. A Kubernetes ClusterIP is this address; so is a native service's. A headless service resolves to its ready instances. (`service-vip`)
- **Policy.** One model, the policy model (go-quicbaas `docs/service-policy/engineering.md`): selectors over unit labels, namespaces and service identities, default deny, compiled to OpenFlow at the instance's port. go-quicbaas signs, stores and serves the documents; the platform compiles and enforces them and keeps no policy store. Security groups are expressed in the same model. A port is admitted only for an instance whose launch is in an affirming attestation result. Kubernetes NetworkPolicy translates into it; there is no second enforcer in the guest. (`workload-network-policy`)
- **Edge.** Load balancers and ingress through gatewayd; certificates by ACME; names through the platform DNS with DNSSEC. For a tenant on confidential nodes, TLS terminates in a reverse-proxy unit of the tenant's own on such a node, holding a key from the tenant's go-xkms; the provider's edge gateway balances at the transport layer and never holds a tenant key or sees tenant plaintext. (`service-ingress`)
- **Encryption in transit.** Between confidential nodes the underlay is untrusted, so the overlay's IPsec carries every frame between them ([overlay](../sdn/overlay/architecture.md#overlay-ipsec)): IKEv2 between every pair of nodes, with a certificate on both ends and a hybrid key exchange in the ordinary build. It is always on for a confidential node, and go-xkms issues the node's tunnel certificate only on an affirming appraisal of the node. The algorithms follow the cryptographic agility contract ([§4.9](#49-cryptographic-agility)). Service-to-service mutual TLS uses the unit SVIDs; a workload that cannot do it is fronted by the trusted reverse proxy (`proxy`).
- No CNI plugin and no kube-proxy: the CRI runtime attaches the sandbox to the SDN itself.
- **Without the platform.** go-quicbaas on nodes with no platform carries a unit's connections in the node agent (go-quicbaas `unit-network`): the same exposure and policy documents, checked at every connection, and the unit has no network interface. On a platform node the SDN replaces that path whole through the `SandboxNetworkAttacher` seam; a node has one or the other, never both.
- **Dependencies.** The service address, the selector policy, the Pod network and confidential nodes are built on tenant VRFs (`tenant`) and the EVPN/VXLAN overlay service (`gateway`).

### 5.2 Storage

- A volume is a go-blockstore volume through go-quicbaas's volume service, attached to the node as a block device. On a confidential node the node agent opens it as LUKS2 inside the guest through go-xkms `luks-key-release`, with the cipher and integrity mode as parameters recorded with the volume (default: AES-XTS with HMAC-SHA-256): the keyslot credential is released on the node's evidence and held in protected memory and the kernel keyring only. The host and the storage backend hold ciphertext and the LUKS2 header.
- With the default a volume on a confidential node is confidential and integrity-protected (go-luks2 `integrity`): whoever holds the storage cannot read it, and a changed block fails to read. The tenant may set the mode to none for a volume; its record and the node's attestation manifest state it, and a tenant's policy may refuse it. No mode detects rollback: a block or a whole volume put back to an older authentic state reads without error. A volume on a confidential node is not live-migrated.
- Per-instance volumes follow the instance ordinal; StatefulSet claims map to them.
- Full Kubernetes uses a CSI driver that is a facade: controller calls map to the platform volume row, node calls to the same open-and-mount step (`kubernetes-csi`). On the API front a PersistentVolumeClaim becomes a volume claim in a native document (plugin `quicbaas.kube`), served by the same volume row.
- A claim for many writers is served by a share of go-quicbaas's file service, through the same driver with a StorageClass of type `share` (`kubernetes-shared-files`): the files are sealed by the node that mounts them, inside the guest on a confidential node, and the service and the storage hold ciphertext. An old copy of a file or of a share put back is refused, which no volume can promise.
- A volume has one writer. Out of scope: many writers on a volume, and snapshots through the Kubernetes API.

### 5.3 Identity and authorization

- **One workload identity**: an x509-SVID `spiffe://<tenant>/svc/<name>.<namespace>`, the tenant CA as trust bundle, issued to an instance only on evidence, valid for one hour by default and 24 hours at most, renewal re-appraised. Native units and Pods get the same certificate at the same path in the unit. The contract is workload identity (go-xkms `docs/attested-workload-identity/engineering.md`). On full Kubernetes, on minors that serve the stable pod certificate API, the same identity also reaches a Pod as a pod certificate issued by go-xkms as an outside signer (go-xkms `kubernetes-pod-certificates`).
- **Pods also get** the Kubernetes projected token for API-server access, signed in go-xkms through the API server's external service-account signer. The token's subject and the SVID name the same service, so a relying party may accept either.
- **Authorization.** Platform APIs: go-qrdb's RBAC and ABAC decision point, one decision point. Network level: the selector policy by identity. HTTP level, for workloads without their own authorization: the trusted reverse proxy. Kubernetes RBAC governs only the tenant's Kubernetes API and cannot widen launch, key-release or network policy set outside it.
- **People**: the platform's IAM (WebAuthn, FIDO2, PIV, OIDC) for native and Kubernetes access alike, with a `kubectl` credential plugin in `platformctl`. (`kubernetes-credential-plugin`)

## 6. The entry paths

### 6.1 Native

The go-quicbaas service descriptor creates units; the descriptor command submits it, as `quicbaas apply` or the same command in `platformctl` ([§11](#11-the-descriptor-and-infrastructure-as-code)). Everything in [§2](#2-the-unit-model) to [§5](#5-network-storage-and-identity-one-engine-each) is available without any Kubernetes code.

### 6.2 Assess and import

Assess and import are commands of plugin `quicbaas.kube` (repository `plugin-quicbaas-kube`): an optional first-party plugin of go-quicbaas, sandboxed only. They appear in `quicbaas` and in `platformctl` through `plugin-commands`; no plugin code runs on the caller's machine, and no daemon or CLI links a Kubernetes module for them.

- Assess reads manifests, rendered Helm charts, or a live cluster, and reports per object: runs natively after import, runs on the API front unchanged, needs full Kubernetes, or unsupported, with the field and the reason. It lists every image with whether it is signed and has provenance. A live cluster is read inside the plugin's sandbox: the cluster's address is on the plugin's approved egress list and the read-only credential is held as a secret. (`kubernetes-assess`)
- Import turns the documented kinds into native descriptors and refuses any other kind or field with a typed error naming it. It returns unsigned descriptors; the caller reviews them, signs them and applies them with the descriptor command ([§11.2](#112-infrastructure-as-code)). Reading a format a customer brings is a product feature. (`kubernetes-import`)
- The platform's side is showing the commands. The rule table, the assess engine and the cluster reader that this repository holds are the plugin's: they leave in the change that follows the plugin serving the commands, not before, and are not extended here. (`kubernetes-commands`)

### 6.3 API front

The API-compatible front: one per tenant, inside the tenant's boundary. It is a compatibility tier and makes no conformance claim. It is the second stage of plugin `quicbaas.kube`: the plugin runs the control-plane units, the provider and the controllers, and the platform supplies the nodes and the network under them. (`kubernetes-api`, `kubernetes-controllers`)

- **Datastore**: the tenant's go-qrdb database with the etcd listener, on the tenant's own three control nodes. The API server uses a subset of the etcd API, and go-qrdb serves that subset exactly: create-if-absent and revision-compared transactions at one revision; ranged reads with a count, a limit and typed errors for a compacted or a future revision; watches with previous values, and progress notifications that are never ahead of delivered events; leases; compaction driven by the API server itself; member list; a status call that reports an etcd version the API server accepts; and a clean `Unimplemented` answer for the range-stream call, so the API server falls back to paging.
- **Control-plane units**: `kube-apiserver`, `kube-controller-manager` and `kube-scheduler` as measured services from signed upstream images. Certificates, the service-account signer and secrets encryption come from go-xkms.
- **Provider** (the plugin's): registers one virtual node per node of the tenant, so scheduler decisions (selectors, affinity, spread, DaemonSets) keep their meaning; creates, updates and deletes a unit instance per Pod on the named node; reports status; serves logs, exec and port-forward through the node agent under launch policy.
- **Controllers** (the plugin's): thin watchers that write native documents and call no platform row. Service and EndpointSlice become exposure documents (`cluster`, `headless`, `loadBalancer`); Ingress and HTTPRoute become `routes`; NetworkPolicy becomes a `workload-network` policy document; PersistentVolumeClaim becomes a volume claim; Node objects come from the tenant's nodes. The network under go-quicbaas enforces the documents: on the platform, `service-vip`, the gatewayd load balancer, `service-ingress`, `workload-network-policy` and the volume row, exactly as for a native service; with no platform, the node agent's path (go-quicbaas `unit-network`). An object the network under it cannot serve is refused with a typed reason on its status.
- **DNS**: the platform DNS serves the tenant's cluster zone at a service address in the tenant's VRF. (`kubernetes-dns`)
- **Login**: client certificates from the tenant CA, or OIDC through the platform's IAM.

Upstream controllers (Deployment, StatefulSet, Job) drive Pods on the API front and on full Kubernetes; the native rollout controller drives native services. One controller owns each instance.

Unsupported on the API front by construction, and reported by assess:

| Feature | Behaviour |
|---|---|
| `privileged`, `hostPath`, `hostNetwork`, `hostPID`, host ports, added device access | The Pod is refused with a typed reason on its status; these are operator-only privilege classes |
| DaemonSets | The object works (one Pod per virtual node); a DaemonSet that needs host access is refused for that |
| Third-party CNI and CSI drivers, device plugins | Not supported: no kubelet plugin registration |
| NodePort | Not supported; LoadBalancer instead |
| Node-level APIs (node proxy, kubelet configuration, static Pods) | Not served |
| Metrics API and HorizontalPodAutoscaler | Served once the provider serves resource metrics |
| PriorityClass preemption, user-set taints | Accepted by the API, no effect; documented |

Works: custom resource definitions, operators and admission webhooks that run as ordinary Pods and create supported kinds, Helm, server-side apply, GitOps controllers in the cluster or outside it.

**Compatibility evidence** (`kubernetes-compatibility`), the plugin's, each part produced by a scheduled CI job and published; the platform runs the same jobs on its own network and publishes the result beside it:

1. A matrix by kind and field: supported, supported with a stated difference, refused; each line backed by a test.
2. A fixed corpus of widely used public Helm charts installed unmodified with `helm install`; the list and the result, failures with the reason.
3. The upstream end-to-end suite run against the API front, with a skip list and a reason per skipped test. The claim is the count and the list, nothing more; it is never presented as a conformance result.

### 6.4 Full Kubernetes

| Component | Project | Requirement |
|---|---|---|
| Datastore semantics | go-qrdb | The etcd subset of [§6.3](#63-api-front) (`etcd-txn`, `etcd-range-delete`, `etcd-watch`, `etcd-status`); proved by the upstream storage tests and a linearizability check under faults (`etcd-kubernetes-conformance`) |
| Datastore placement | go-qrdb | Every Raft group of a tenant, its home group included, has replicas only on nodes the tenant's signed placement policy admits (`serving-set-placement`) |
| Cluster PKI | go-xkms | A per-cluster intermediate under the tenant CA, a front-proxy CA, client and serving profiles, renewal by ACME |
| Secrets at rest | go-xkms | KMS v2 plugin on a Unix socket, within the interface's size limits; the key identifier changes on rotation (`kubernetes-kms-plugin`) |
| Token signing | go-xkms | Service-account tokens signed in go-xkms through the API server's external service-account signer, stable from Kubernetes 1.36 (`kubernetes-token-signer`) |
| Pod identity | go-xkms | The workload identity delivered to a Pod as a pod certificate issued by go-xkms as an outside signer, on minors that serve the stable pod certificate API (`kubernetes-pod-certificates`) |
| Key release, workload identity, confidential-VM appraisal | go-xkms | `attested-key-release`, `attested-workload-identity`, `confidential-vm-appraisal` |
| CRI | go-quicbaas | The runtime service, the image service, container and sandbox stats, and the streaming server for exec, attach and port-forward, over the node agent's runtime: sandboxes, measured container start, logs. Proved by the upstream CRI test suite, then by the node conformance tests, before any cluster-level run (`kubernetes-cri`) |
| Node image | go-trusted-platform | A signed image per supported Kubernetes minor: the upstream kubelet with `containerRuntimeEndpoint` set to the node agent's CRI endpoint, no other runtime; reference values registered (`kubernetes-node-image`) |
| Attested join | go-trusted-platform | A node joins after appraisal; kubelet client and serving certificates through ACME; no bootstrap token (`kubernetes-node-image`) |
| Cluster lifecycle | go-trusted-platform | Create, scale and delete a tenant cluster; an admin kubeconfig (`kubernetes-cluster`) |
| Control plane and controllers | plugin `quicbaas.kube` | The control-plane units and the controllers of the API front ([§6.3](#63-api-front)); a full cluster needs the plugin enabled for the tenant |
| DNS | go-trusted-platform | The same as the API front (`kubernetes-dns`) |
| Pod network | go-trusted-platform | Pod addresses from the tenant's IPAM, routed in the tenant VRF by the OVS instance inside the guest (`kubernetes-network`) |
| Volumes | go-trusted-platform | The CSI facade; LUKS2 opened in the guest; key released on evidence (`kubernetes-csi`) |
| Upgrades | go-trusted-platform | The control plane as a release; nodes by cordon, drain and replacement; version skew refused (`kubernetes-upgrade`) |
| Conformance | go-trusted-platform | The upstream conformance suite run against this path, on kubelet nodes, per supported minor in a scheduled job, result published (`kubernetes-conformance`) |

The platform supports the three newest upstream minors, none older than 1.36, as unmodified upstream binaries.

### 6.5 Where a tenant's control plane and datastore run

A tenant that uses the API front or full Kubernetes has control nodes of its own, three nodes that serve it alone and run the platform node software: confidential VMs admitted by attestation, or standard nodes where the tenant chooses the standard kind for them (the project owner's decision, company ruling 2397). The choice is the tenant's own, in the declaration of its control pool; nothing falls back to it. The status of the cluster and the tenant's manifest say which kind the nodes are, and with standard nodes that the operator of the host is trusted with their memory. Every Raft group of the tenant, its home group and the etcd-enabled database included, has replicas only on those nodes, the tenant's serving set (go-qrdb `serving-set-placement`, `strict-tenant-isolation`). The tenant's policy names them with `dedicated_node`, so no other tenant's group, store or key rests on them. The API server talks to the etcd listener on its own node. A node outside the serving set relays a tenant connection unterminated and never terminates, authenticates or forwards on behalf for it. Tenant plaintext, the tenant barrier key and the cluster's state stay inside the tenant's confidential VMs, and the deployment keeps one cluster engine. A tenant cluster has three control nodes. They vote in the tenant's own groups. In the group that holds the cluster's metadata only the system tenant's nodes vote; a tenant's control node keeps a copy of it and follows (go-qrdb `raft-operator`).

A node of the same cluster outside a tenant's serving set holds the residual list go-qrdb `serving-set-placement` states: the tenant's identifier and display name, its isolation type, plan and usage counters, the placement of its groups, its public CA certificate, and the tenant name in relayed connections. That is the shared-network isolation class. A tenant for which the residual is not acceptable takes the `dedicated-cluster` class: a cluster engine of its own with no shared system store (`tenant-isolation-class`).

The system tenant can have nodes of its own in the same way: a placement policy of its own keeps its home store on them and every customer tenant's off them, and they may be confidential nodes ([§4.5](#45-isolation-per-node-confidential-vms-by-default)). What every node of the cluster replicates is go-qrdb's to state and does not follow from this.

Rejected: the provider's nodes holding the tenant's groups (plaintext outside the boundary); a separate go-qrdb cluster per tenant as the default (a second engine per deployment; it is the `dedicated-cluster` class).

## 7. Kubernetes to native mapping

| Kubernetes kind or field | Native concept |
|---|---|
| Namespace | namespace inside the tenant |
| Pod | unit instance |
| Pod `containers[]`, sidecars | unit template containers, role `main` or `sidecar` |
| `initContainers` | role `init`, run in order before `main` |
| liveness, readiness and startup probes | probes on the container; readiness gates registration and the service address |
| `restartPolicy` | restart policy on the unit; replacement by the controller |
| Deployment `replicas` | scale: a replica count |
| Deployment `strategy` RollingUpdate (`maxSurge`, `maxUnavailable`) | rolling strategy |
| Deployment `strategy` Recreate, blue/green, canary | A/B switch; further strategies on the same interface |
| revision history, rollback | previous release generations kept; transparency-log record |
| StatefulSet | scale with stable identity: ordinal names, per-instance volumes, ordered rollout |
| DaemonSet | scale: one instance per node matching a selector |
| Job, CronJob | job unit; a schedule on the scheduler |
| HorizontalPodAutoscaler | a scale target driven by a metric |
| ConfigMap, `envFrom`, config volume | parameter-store references, resolved at launch as environment or files |
| Secret, secret volume | secret references released by go-xkms at launch |
| `resources.requests` and `limits` | placement resources and runtime limits |
| `nodeSelector`, node affinity | placement constraints |
| pod affinity and anti-affinity | placement affinity and anti-affinity over groups |
| `topologySpreadConstraints` | placement spread with a maximum skew |
| taints, tolerations, cordon, drain | node cordon and drain; taints |
| PriorityClass, preemption | none |
| Service ClusterIP | service address in the tenant VRF, a registry name, a DNS name |
| headless Service | DNS records per ready instance |
| Service LoadBalancer | gatewayd load-balancer address |
| Service NodePort | none natively; full Kubernetes only |
| Ingress, Gateway API HTTPRoute | routes on gatewayd's reverse proxy, certificate by ACME |
| NetworkPolicy | selector policy, compiled to OpenFlow at the instance's port, default deny |
| PersistentVolumeClaim, StorageClass | a volume declared in the descriptor, per instance; a pool as class |
| `emptyDir` | a unit-scoped scratch volume |
| `hostPath`, `hostNetwork`, `hostPID`, `privileged` | operator-only privilege classes; refused to tenant units; reported by assess |
| ServiceAccount | the service identity (SVID) |
| projected service-account token | a token signed by go-xkms for the same identity |
| Role, ClusterRole, bindings | Kubernetes RBAC inside a Kubernetes API only; not carried by import |
| PodDisruptionBudget | minimum available during drain and rollout |
| PodSecurity admission, image policy | launch policy: default deny, signed images, provenance |
| CustomResourceDefinition, operators | served by the upstream API server on the API front and full Kubernetes; refused by import |
| RuntimeClass | isolation class |

## 8. Placement on the unit model

A service descriptor declares placement in the placement engine's own terms (constraints, affinity, anti-affinity, spread, strategy), applied per instance with the service as the group. Attested node attributes ([§4.5](#45-isolation-per-node-confidential-vms-by-default)) and provider attributes ([§12](#12-the-platform-on-the-peer-to-peer-network)) are labels in the same vocabulary. An importer and the API front map onto that one vocabulary. Fleet-role placement (go-quicbaas `declarative-placement`), which places a workload class on hosts, reads the same attested capability labels.

## 9. Encrypted images with in-guest pull

The registry is inside the trust boundary and supports encrypted images pulled inside the guest.

| Part | Design | Project |
|---|---|---|
| Format | The ocicrypt encrypted-layer format (`+encrypted` layer media types, wrapped keys in layer annotations), with the ocicrypt key-provider protocol as the seam to go-xkms: each layer encrypted with its own symmetric key, the layer's media type marked encrypted, the wrapped layer key in the layer's annotations; the image configuration, which lists the digest of every plaintext layer, stays readable | go-quicbaas |
| Key wrapping | A layer key is wrapped by a named tenant image key held in go-xkms and never exported; wrapping is a go-xkms call through the key-provider protocol, not a key file or a recipient public key on disk. Layer keys exist only in go-xkms and in the node agent's process | go-xkms `image-key-wrap` |
| Signing | The signature and provenance cover the manifest of the encrypted image, so they are verified before any key is asked for. The launch measurement records that manifest digest; the configuration it names binds the plaintext layers | go-xkms image signing, go-quicbaas measured launch |
| Registry | The one registry of the stack. Runs as a unit on the tenant's nodes. Stores and serves a manifest as the exact bytes pushed, stores encrypted layers and annotations as opaque blobs, and never holds a layer key. Blobs are encrypted at rest under the tenant's DEK; encrypted layers may also be mirrored or cached on storage outside the boundary without exposing content | go-quicbaas `oci-registry` |
| Pull | In the node agent's process: fetch over mutual TLS; verify the manifest's signature and provenance before any layer is fetched; ask go-xkms to unwrap each layer key, a key release against the node's evidence and the image's release policy; decrypt; check each plaintext layer against the signed configuration; unpack onto the node's LUKS2 scratch volume. On a confidential node all of it is inside the guest | go-quicbaas `container-runtime`, `image-encryption` |
| Push | The build encrypts before pushing, or the tenant's registry-side builder, itself a measured unit, encrypts on the way in. A tenant setting refuses unencrypted layers | go-quicbaas |
| Kubernetes paths | The same pull: on the API front the provider starts units through the node agent; on full Kubernetes the CRI image service is the node agent. No other component pulls an image | go-quicbaas |

The host of a confidential node sees encrypted traffic to the registry and to go-xkms, encrypted blocks on the scratch volume, and the size and timing of the pull. It does not see layer contents, layer keys, the image key, or which files a layer holds. Not hidden: image names, tags, sizes and layer counts from whoever operates the registry's storage; the fact of a deployment from the readers of the tenant's transparency log.

Rejected: a format of our own (no outside tool could produce or read it); whole-image encryption (loses per-layer deduplication and serving by digest); decrypting in the registry and serving plaintext to nodes (the registry would hold keys and plaintext would cross the network); a pull by a host-side component that hands the root filesystem to the guest.

## 10. The `kubernetes` build tag

All Kubernetes support sits behind one shared build tag, `kubernetes`, so an optimized or device build leaves it out. Under `!kubernetes` each gated entry point is a stub that returns a descriptive error.

| Project | Behind `kubernetes` | Default |
|---|---|---|
| go-qrdb | Nothing. The etcd listener keeps its own tag, `qrdb_etcd`; etcd correctness is part of that feature. The upstream storage suites are test-only files under a test tag | unchanged |
| go-xkms | The KMS v2 plugin, the external token signer adapter, the pod-certificate signer, the Kubernetes certificate profiles | off |
| go-quicbaas | The CRI endpoint in the node agent | off |
| plugin `quicbaas.kube` | Nothing. Manifest reading, the API front's provider, the controllers and the compatibility jobs are in the plugin, a sandboxed plugin in its own repository, and in no build of a daemon or CLI | enabled per tenant |
| go-trusted-platform | `platformctl kube cluster` (`kubernetes-commands`), the CSI facade, cluster lifecycle, the node-image recipes, the conformance job | on in the server build; off in device and appliance profiles, [`platform-extension-points`](../platform-extension-points/architecture.md), [`platform-kinds`](../platform-kinds/architecture.md), [`network-function-units`](../network-function-units/architecture.md), [`plugin-console`](../plugin-console/architecture.md), [`plugin-commands`](../plugin-commands/architecture.md) |

Never behind it: the unit model (sandbox, composition, scale, health, jobs, config), key release and identity on evidence, image encryption, the policy engine, the service address, ingress, selector policy, volumes, confidential nodes, the attestation API, the native descriptor and its command. Those are the platform; Kubernetes is one way in.

The tag complements the separate-binary rule of [§3](#3-layers): the CSI facade is a separate binary from a nested module, and the provider and controllers are in plugin `quicbaas.kube`, so `platformd` never links the Kubernetes client libraries even with the tag on; the tag removes the verbs, commands and adapters from the daemons and CLIs. `platformctl kube` links no Kubernetes module in either tag state; until the plugin serves assess it still holds the manifest reader and the separate reader binary (`kubernetes-commands`). Both tag states compile in CI. The upstream storage tests and the conformance suite are scheduled jobs; the chart corpus is a scheduled job of the plugin.

Rejected: no tag (every build, appliances included, carries the Kubernetes surface and its dependencies); one tag per Kubernetes feature (combinations to keep compiling with no requirement behind them); a project-prefixed tag per repository (one feature, one name).

## 11. The descriptor and infrastructure as code

### 11.1 One canonical descriptor

The go-quicbaas service descriptor is the canonical format: signed, complete on its own, and the only thing the service plane stores. Kubernetes formats are an input: compiled into it by import, or served as themselves by the API front, where each Pod becomes a unit instance.

The native descriptor uses Kubernetes' envelope (`apiVersion`, `kind`, `metadata`, `spec`) under the platform's own API group, and the same field names and meanings as a Pod specification wherever the concept is the same: containers, image, command, environment, resources, probes, volumes and mounts. The schema is the unit and native descriptor schema (go-quicbaas `docs/native-descriptor/engineering.md`). What Kubernetes has no place for is typed and first-class: the signature envelope and provenance, launch policy and measurement, TEE type and isolation class, key-release policy, the tenant, exposure through the platform's gateway. A reader who knows Kubernetes can read it; a Kubernetes manifest translates into it almost field for field; it does not present itself as a Kubernetes object, and the native kind for a long-running workload is not named `Service`.

On the API front, where an object must stay a Kubernetes object, trust settings travel as a small set of documented annotations and runtime classes, with per-namespace defaults set in native policy documents. They only select among what the tenant's signed policy already admits.

Rejected: Kubernetes formats only (the core model tied to an upstream schema and its deprecations; signature, measurement policy, TEE type and key release as untyped strings; no format in a build without Kubernetes support); a descriptor of our own unrelated to Kubernetes (a new dialect for every user and no migration path).

### 11.2 Infrastructure as code

The infrastructure-as-code path, with or without the `kubernetes` tag, is the signed native descriptor applied with the descriptor command (`quicbaas apply`, or the same command mounted in `platformctl`) and reconciled by the go-quicbaas service plane (go-quicbaas `native-descriptor`, `descriptor-apply`).

- A repository holds descriptors: services, jobs, policies, volumes, exposure. A pipeline signs them with the tenant's release key through go-xkms and runs the descriptor command (`apply -f`). The go-quicbaas service plane stores the signed desired state in the tenant's go-qrdb store and its controllers converge the running state to it; the platform keeps no desired state of its own; every change is in the transparency log.
- Plugin `quicbaas.delivery` (repository `plugin-quicbaas-delivery`) is such a pipeline, optional and sandboxed: it reads a repository's descriptors at a release, pins every image to its digest, shows the diff, waits for the approver, has the set signed with the repository's release key through go-xkms and applies it. When the repository holds Kubernetes manifests it calls the import of plugin `quicbaas.kube`, and refuses the delivery with a typed error naming that plugin when it is not enabled.
- `diff` shows desired against running state; `apply --prune` removes what the repository no longer declares. Nothing runs that is not in signed desired state, so drift is a detectable fault.
- A tool whose state file lives outside the platform is not the workload path: that file would be a second, unsigned record of desired state outside the attested system.

The deployment is layered, and every object kind has exactly one writer class, recorded on the object (go-quicbaas `writer-class`, `platform-writer-class`). The host layer writes no platform object: it supplies machines, disks, addresses, the node's configuration file and delivery of the seed, through OpenTofu with stock providers and the node module (go-quicbaas `node-package`), or through `platformctl bootstrap` on bare metal.

| Writer class | Writes | Through |
|---|---|---|
| seed | Cluster-wide settings, the first tenants with their first administrator, the automation principal | A signed seed applied once at first boot (go-quicbaas `seed`, `seed-bootstrap`) |
| api | Infrastructure objects: tenants and quotas, roles, assignments, policies, identities, projects; and the platform's own kinds: compute hosts, node pools, networks, gateway objects, volumes, tenant clusters (`platform-iac-contract`, `platform-writer-class`) | An OpenTofu provider over the public SDK, or the SDK itself |
| descriptor | Workloads: services, jobs, service policy, volumes a service claims, exposure | The signed native descriptor only |

The provider has no resource that applies a descriptor, `apply --prune` removes only descriptor objects, and a delete from another writer class is refused.

## 12. The platform on the peer-to-peer network

The platform runs on the letstrust.net peer-to-peer network ([../p2p/README.md](../p2p/README.md)) as a place where trusted hosting providers and consumers meet, and it is the network's own secure backbone.

### 12.1 What workload hosting adds to the network

| Need | Design |
|---|---|
| Node admission | A provider's node is admitted only by hardware attestation (`network-admission`) |
| A role for hosting workloads | A rule role, **workload host**: granted by rule (a qualifying confidential hardware class, the governed node-image measurement, a minimum score), lapsing the moment the node stops meeting it, enforced by go-quicbaas placement (`workload-host-role`) |
| Verifiable provider capability | A node's attested attributes (TEE type, processor generation, firmware TCB level) are taken from its appraised evidence and written by the Verifier; capacity is the provider's statement and is shown as such. They are the same node labels as TEE selection, so a descriptor or a Pod selects a provider's hardware the way it selects a TEE type. The record is the capability record of the network contract ([../p2p/contract.md](../p2p/contract.md)) (`attested-capability-records`) |
| A consumer verifies a provider without trusting its operator | The consumer's own Verifier, in the consumer's cell, appraises the node's fresh evidence against the governed measurement and the vendor endorsement chain before any key is released to it; the operator signs nothing that is trusted. The auditor bundle is the same for a hosted node |
| Tenant data never readable by a provider | A workload host is a confidential node; state keys by release on evidence; encrypted images; TLS terminated inside the tenant's nodes. A node without confidential hardware cannot hold the workload-host role for another party's workloads. Encrypting a tenant's Raft log does not by itself exclude the hosting operator, because every replica applies entries in memory: a replica on another operator's node needs the dedicated log under the tenant's key (go-qrdb `strict-tenant-isolation`), a confidential node, and the tenant key released on appraisal |
| Placement across independent providers | Operator, site, hardware vendor and jurisdiction as topology labels in the placement engine, so a service spreads its instances over operators with the spread constraint and a tenant's Raft groups through go-qrdb `serving-set-placement`; nodes at different providers join one tenant VRF through the encrypted node tunnels (`cross-provider-placement`) |
| Metering | Usage records of what was allocated (node class, memory, storage, time) and when, signed by the provider's node, countersigned by the consumer's control plane, appended to a log both can prove. Evidence only: the network carries no coin, payment, escrow or reward, and settlement happens outside it. The record is the usage record of the network contract ([../p2p/contract.md](../p2p/contract.md)) (`signed-usage-records`) |

### 12.2 What the workload architecture gives the network

- **The backbone's own services are units.** Directory nodes, log nodes, CA issuers, co-signers and gateways run as native services: signed releases, measured launch, the governed measurement as reference values, rollout by the one controller.
- **One enforcement point for roles.** A role lapses when a node's verdict does; the service plane's admission and the SDN's port admission act on verdicts.
- **Published services.** A tenant's service is published to the directory through the service registry's published scope, with its attested attributes, and reached through anycast ingress.
- **Kubernetes on the network.** A tenant's API front or full cluster is a set of units and nodes like any other and can run on providers' workload hosts, with the control plane inside the tenant's confidential nodes. Latency between providers bounds what a Raft group spread over them can do; a tenant that needs low latency constrains placement to one site.

## 13. Migration from Kubernetes

1. **Assess.** The assess command of plugin `quicbaas.kube` against manifests, charts or a live cluster ([§6.2](#62-assess-and-import)).
2. **Bring images.** Images are copied into the tenant's registry and signed with the tenant's release key under a recorded "imported" provenance statement, or admitted by an audited allow-unsigned grant that shows in the evidence. Nothing is silently trusted.
3. **Deploy.** `kubectl` and Helm against the tenant's API front with the same manifests, or the plugin's import command to native services. One tenant may use both for different workloads; they share the VRF, DNS and policy.
4. **Run side by side.** The old cluster's network joins the tenant's VRF through a gatewayd tunnel; DNS forwards both ways; traffic shifts by weight at the load balancer or in DNS.
5. **Cut over.** Move the names; keep the old cluster until the rollback window closes.

Data in stateful workloads moves by the application's own replication, or by backup and restore into platform volumes. The platform provides no cross-cluster volume copy.

| Customer | Path |
|---|---|
| New software, devices and edge; the highest assurance | native |
| Teams with Helm charts and GitOps running ordinary stateless and stateful services | API front |
| Teams leaving the Kubernetes API | import |
| Teams that need node-level features, third-party operators with host access, or unmodified upstream Kubernetes on their nodes by contract | full Kubernetes |

## 14. Stages

Each stage is built bottom-up, lower projects first.

| Stage | Delivers | Projects | Depends on |
|---|---|---|---|
| 0. Seams | The go-quicbaas `services`, `container-runtime`, `declarative-placement` and `oci-registry` rows shaped for the unit model (container list with roles, instance records, rollout by generation, namespaced names, a sandbox-first runtime, a staged pull, encrypted layers stored opaque); go-qrdb `etcd-txn` | go-quicbaas, go-qrdb | none |
| 1. Native complete | Scale, composition, health, jobs, config; key release and identity on evidence; encrypted images; the native descriptor and its command (apply, diff, get, delete, prune); the default network path of a unit (go-quicbaas `unit-network`); service address, ingress, selector policy; the auditor bundle | go-xkms, go-quicbaas, go-trusted-platform | stage 0 |
| 2. Assess and import | The assess report, the importer and the kind matrix, as commands of plugin `quicbaas.kube`; the platform shows the commands | plugin `quicbaas.kube`, go-quicbaas, go-trusted-platform | stage 1; the extension host, call context and command tables of stage 6 |
| 3. Confidential nodes | SEV-SNP guests with verifier-side appraisal, attested cluster join, the node agent, OVS and LUKS2 in the guest, in-guest pull, recovery by attestation, encrypted node tunnels; SEV-SNP and TDX, each accepted on a confidential VM of its class. The workload-host role builds on this stage | go-enclave, go-xkms, go-trusted-platform | a confidential VM of the class, local or a cloud instance; runs beside stages 1 and 2 |
| 4. API front | etcd semantics proved; Kubernetes PKI, KMS plugin, token signer; the plugin's provider and controllers; the compatibility evidence | go-qrdb, go-xkms, plugin `quicbaas.kube`, go-trusted-platform | stages 1 and 2; stage 3 for the confidential claim |
| 5. Full Kubernetes | CRI, node image, attested join, pod certificates, cluster lifecycle, CSI facade, upgrades, the conformance run | go-quicbaas, go-trusted-platform | stage 4 |
| 6. Plugin system | The plugin manifest and package, the extension host and call context, the capability grant, registered kinds and change feeds, lifecycle, admission and revocation, the kit and conformance suite, the catalog; the platform's extension points, kinds, network functions, console panels and commands; the marketplace and hosted offerings on the network | go-qrdb, go-xkms, go-quicbaas, go-trusted-platform | stages 1 and 3; the network rows for the marketplace |

Every stage is Dev complete scope; the stages are a build order, not a release order. No stage makes a confidential claim before a node of the class passes its suites on a confidential VM of that class.

## 15. Design decisions

| Decision | Rejected | Why rejected |
|---|---|---|
| One unit primitive in go-quicbaas; three drivers | A separate pod model for Kubernetes beside native services | Two models means two measurement, identity, network and volume integrations, and the second one is the untrusted one |
| The API front uses unmodified upstream `kube-apiserver`, controller manager and scheduler; only Pod realisation is the platform's | A Kubernetes-compatible API server of our own | It re-implements discovery, OpenAPI, watch semantics, server-side apply, custom resources and admission for less fidelity |
| Upstream controllers drive Pods; the native rollout controller drives native services | Translating every Deployment into a native service behind the API | Two controllers would fight over the same instances, and upstream semantics would be approximated |
| Full Kubernetes only with the go-quicbaas CRI endpoint | Another container runtime in the node image | Workloads would not be attested ([§1](#1-the-shape)) |
| The CRI runtime attaches the sandbox to the SDN itself; no CNI plugin, no kube-proxy | A CNI plugin with kube-proxy or an in-guest policy agent | A second network engine and a second policy engine inside the guest |
| Services, load balancers, ingress, network policy and volumes are platform-native rows; the Kubernetes controllers are thin watchers that write native documents and call no platform row | A cloud controller manager, CNI and CSI that carry the logic; controllers that call platform rows | Native services would get none of it, and the logic would live at the wrong layer; a controller that calls a platform row works only with the platform and translates the same kinds a second time beside import |
| Each tenant's control plane and datastore on that tenant's own confidential nodes | The provider's nodes hold tenant cluster state | Tenant plaintext outside the tenant's boundary |
| Kubernetes code in five places, each a nested module, a separate binary or a sandboxed plugin | `k8s.io` modules linked into the daemons | Upstream dependency weight and cadence inside the daemons |
| Manifest reading, the API front and its controllers are one optional sandboxed plugin of go-quicbaas (`quicbaas.kube`) | The same in this repository behind `platformctl kube`; built into go-quicbaas under the `kubernetes` tag; the front in the plugin with the controllers here | A go-quicbaas with no platform could take no Kubernetes manifest; more code in the core; a front that works only with the platform |
| One descriptor command, written in go-quicbaas and mounted by `platformctl` | A command only in `platformctl`; a command only in `quicbaas` | A go-quicbaas with no platform would have an API and no command; platform operators would need two CLIs |
| A go-quicbaas with no platform carries a unit's connections in the node agent, and the SDN replaces that path whole | A node-local bridge with forwarded ports and packet-filter rules in go-quicbaas; no network without the platform | Ports opened on node addresses, no caller identity across nodes and packet-filter management in go-quicbaas; a go-quicbaas that cannot serve what it runs |
| Import is a product feature | Refusing foreign formats | Reading a format a customer brings is how a customer arrives |
| One confidential VM per node by default, shared by tenants; a node of its own for a tenant whose settings ask for it; standard nodes where no confidential node is available | Per-unit CVMs by default; a confidential node for each tenant without asking | [§4.5](#45-isolation-per-node-confidential-vms-by-default) |
| Nodes replaced with re-attestation, never live-migrated | Live migration of confidential guests | [§4.5](#45-isolation-per-node-confidential-vms-by-default) |
| Recovery by key release on evidence; custodian quorum for cold start | A provider recovery key; sealing only to one TEE | [§4.8](#48-recovery) |
| A tenant's groups confined to its serving set on the shared network, with a dedicated cluster as the stronger isolation class | A cluster per tenant for every tenant | [§6.5](#65-where-a-tenants-control-plane-and-datastore-run) |
| One writer class per object kind: seed, API, descriptor | A provider resource that applies a descriptor | [§11.2](#112-infrastructure-as-code) |
| One shared `kubernetes` build tag | No tag; a tag per feature | [§10](#10-the-kubernetes-build-tag) |
| One canonical signed native descriptor in Kubernetes' envelope and field names, Kubernetes formats as input | Kubernetes formats only; an unrelated dialect | [§11.1](#111-one-canonical-descriptor) |
| The ocicrypt encrypted-layer format, layer keys wrapped in go-xkms through the key-provider protocol, pull inside the guest | A format of our own; registry-side decryption; host-side pull | [§9](#9-encrypted-images-with-in-guest-pull) |

## 16. Approaches compared

The comparisons below describe approaches as this design uses them; they are not statements about the current behaviour of any other project.

| Approach | What this design takes | Where it differs |
|---|---|---|
| Confidential computing as protection of data in use by a hardware-based, attested trusted execution environment | The word "confidential" is used only for SEV-SNP, TDX and TrustZone tiers | Nothing |
| RATS roles, CoRIM reference values, EAT and UCCS evidence | The stack's attestation model and the formats of the auditor bundle | Nothing |
| A key broker that challenges, takes evidence and returns a resource wrapped to a key the evidence binds | The shape of the evidence and key-release protocol | The broker, the Verifier, the key store and the reference-values store are one service; no second wire protocol is served |
| A runtime class per isolation level, a lightweight VM per pod | The isolation class on the unit | The default is a container on a confidential node, which tenants may share; a VM per unit is a later class. The class names of such runtimes may be accepted as aliases |
| Pods in TEEs with an in-guest agent, in-guest image pull and a key broker releasing secrets on evidence | Key release on evidence; pull inside the boundary; policy enforced below the orchestrator | The control plane is inside the tenant's boundary; policy, Verifier, key service and transparency log are one system with the datastore and the SDN; per-unit guests are optional |
| A whole Kubernetes cluster inside confidential VMs with encrypted node networking and encrypting storage | The whole-cluster boundary of [§6.5](#65-where-a-tenants-control-plane-and-datastore-run) | Per-container measurement, signed launch policy and per-workload key release; the datastore, key service, load balancer and DNS are inside and part of the same attested system |
| Confidential worker nodes under a provider-run control plane | Possible capacity for confidential nodes, where the guest's launch measurement is under the platform's control | The tenant's control plane, keys and evidence are the tenant's |
| SPIFFE workload identity | The X.509 SVID as the one workload identity | Issuance is conditional on attestation |
| Signed image attestations stored beside images as OCI referrers | Signatures and provenance read by standard tooling | Signing keys are hardware-held; the transparency log is the tenant's |

## 17. SPEC rows

The rows that specify this architecture, by project. Each project's SPEC is the contract for its rows.

| Project | Rows |
|---|---|
| go-qrdb | `etcd-txn`, `etcd-range-delete`, `etcd-watch`, `etcd-status`, `etcd-kubernetes-conformance`, `serving-set-placement`, `firstboot-seed`; with `etcd-compatibility`, `strict-tenant-isolation` and `replica-forwarding` |
| go-xkms | `attested-key-release`, `attested-workload-identity`, `confidential-vm-appraisal`, `attested-cluster-join`, `luks-key-release`, `image-key-wrap`, `kubernetes-pki`, `kubernetes-kms-plugin`, `kubernetes-token-signer`, `kubernetes-pod-certificates`, `hardware-root-endorsement`, `crypto-agility`, `seed-signing`, `state-key-provider`, `ca-continuity` |
| go-quicbaas | `services`, `container-runtime`, `declarative-placement`, `oci-registry`, `service-policy`, `measured-launch`, `orchestration-volumes`, `deployment` (shaped for the unit model and the deploy path); `native-descriptor`, `unit-network`, `service-scale`, `unit-composition`, `unit-health`, `service-jobs`, `unit-config`, `unit-identity`, `unit-isolation`, `image-encryption`, `kubernetes-cri`, `kubernetes-build-tag`, `measurement-register`, `kmip-key-store`, `node-package`, `seed`, `iac-contract`, `writer-class`, `state-backend`, `iac-contract-extended`, `fleet-node-enrolment`, `openapi-generated`, `unit-supervision`, `unit-process-class`, `static-units`, `system-units`, `agent-handover`, `public-surface-stability`; `plugin-namespace`, `plugin-manifest`, `plugin-host`, `plugin-capabilities`, `plugin-call-context`, `plugin-kinds`, `plugin-events`, `plugin-data`, `plugin-lifecycle`, `plugin-admission`, `plugin-revocation`, `plugin-observability`, `plugin-kit`, `plugin-conformance`, `plugin-catalog`, `plugin-commands`, `plugin-metering`, `plugin-providers` |
| plugin `quicbaas.kube` (repository `plugin-quicbaas-kube`) | Assess, import, the API front with its provider, the controllers and the compatibility evidence; the platform's side of each is `kubernetes-assess`, `kubernetes-import`, `kubernetes-api`, `kubernetes-controllers` and `kubernetes-compatibility` |
| plugin `quicbaas.delivery` (repository `plugin-quicbaas-delivery`) | Delivery of a release as a signed descriptor set ([§11.2](#112-infrastructure-as-code)) |
| go-luks2 | `integrity`, `online-key-rotation` |
| go-trusted-platform | [`service-vip`](../service-vip/architecture.md), [`service-ingress`](../service-ingress/architecture.md), [`workload-network-policy`](../workload-network-policy/architecture.md), [`confidential-node`](../confidential-node/architecture.md), [`confidential-recovery`](../confidential-recovery/architecture.md), [`tdx`](../tdx/architecture.md), [`attestation-api`](../attestation-api/architecture.md), [`descriptor-apply`](../descriptor-apply/architecture.md), [`kubernetes-assess`](../kubernetes-assess/README.md), [`kubernetes-import`](../kubernetes-import/architecture.md), [`kubernetes-api`](../kubernetes-api/architecture.md), [`kubernetes-controllers`](../kubernetes-controllers/architecture.md), [`kubernetes-compatibility`](../kubernetes-compatibility/architecture.md), [`kubernetes-node-image`](../kubernetes-node-image/architecture.md), [`kubernetes-cluster`](../kubernetes-cluster/architecture.md), [`kubernetes-network`](../kubernetes-network/architecture.md), [`kubernetes-csi`](../kubernetes-csi/architecture.md), [`kubernetes-dns`](../kubernetes-dns/architecture.md), [`kubernetes-upgrade`](../kubernetes-upgrade/architecture.md), [`kubernetes-conformance`](../kubernetes-conformance/architecture.md), [`kubernetes-commands`](../kubernetes-commands/architecture.md), [`tenant-isolation-class`](../tenant-isolation-class/architecture.md), [`seed-bootstrap`](../seed-bootstrap/architecture.md), [`seed-trust-measurement`](../seed-trust-measurement/architecture.md), [`platform-iac-contract`](../platform-iac-contract/architecture.md), [`platform-writer-class`](../platform-writer-class/architecture.md), [`platform-provider-seam`](../platform-provider-seam/architecture.md), `public-surface-stability`, [`platform-services`](../platform-services/architecture.md), [`deployment-modes`](../deployment-modes/architecture.md); with `sev-snp`, `volume`, `registry`, `compute`, `attestation`, `daemon` and `gateway-supervisor` |

The contracts the rows cite, each written once:

| Contract | Where |
|---|---|
| Unit and native descriptor schema | go-quicbaas `docs/native-descriptor/engineering.md` |
| Policy model | go-quicbaas `docs/service-policy/engineering.md` |
| Evidence and key-release protocol | go-xkms `docs/attested-key-release/engineering.md` |
| Workload identity | go-xkms `docs/attested-workload-identity/engineering.md` |
| Provider capability record and usage record | [../p2p/contract.md](../p2p/contract.md) |
| Cryptographic agility | go-xkms `docs/crypto-agility/engineering.md` |
| Plugin manifest and package | go-quicbaas `docs/plugin-manifest/engineering.md` |
| Extension host and call context | go-quicbaas `docs/plugin-host/engineering.md` |
| Capability grant | go-quicbaas `docs/plugin-capabilities/engineering.md` |

## 18. Managed services as plugins

A managed service and a plugin are one mechanism: a signed package of units with one manifest, always out of process, reaching the host through the SDK under its own attested identity and an explicit capability grant. The mechanism, its contracts and its rows are go-quicbaas's (`docs/plugin-manifest/engineering.md`, `docs/plugin-host/engineering.md`, `docs/plugin-capabilities/engineering.md`); the platform adds its extension points to the one extension host and has no loader, registry, grant store or proxy of its own.

| Part | Design | Row |
|---|---|---|
| The platform's own services | Each service outside the core ships a plugin manifest in a signed package whose publisher is read from the signature, and holds only its grant | `platform-services` |
| One front door | The platform's API is a module of the unified node, so platform and plugin surfaces share authentication, authorization and audit | `daemon` |
| Extension points | Console panels, network functions, compute drivers and node-image recipes are registered with the go-quicbaas extension host as data; providers are obtained only from it | `platform-extension-points` |
| Kinds | The platform's object kinds are registered kinds, served by the host from their schemas, so the infrastructure-as-code contract holds by the registry's test | `platform-kinds` |
| Network functions | A plugin unit attached to the SDN as a port in a service chain declared by signed policy; it sees only the traffic steered to it; not a datapath plugin | `network-function-units` |
| Console and CLI | A panel in a sandboxed frame limited to the plugin's routes; command tables rendered in `platformctl`, with no plugin code on the caller's machine; the commands of `quicbaas.kube` and `quicbaas.delivery` appear this way | `plugin-console`, `plugin-commands` |
| Marketplace | Signed catalog records published and searched on the network, attested attributes apart from statements, revocation through the trust log; no price, payment or token | `plugin-marketplace` |
| Hosted offerings | A provider runs an offering on its confidential nodes; the consumer's own Verifier affirms the node and the offering's launch measurement before use, and key release is bound to both | `hosted-offerings` |
| Metering | A plugin's declared usage dimensions beside the allocation in the usage record | `signed-usage-records` |

Two ways to consume a service on the network:

| Mode | Where it runs | What the consumer trusts |
|---|---|---|
| Install into the consumer's tenant | The consumer's own nodes, or workload hosts the consumer chose | The package signature, its measurement and its grant. The publisher never sees data |
| Hosted offering | The provider's confidential nodes | The provider node's evidence appraised by the consumer's own Verifier, the offering's launch measurement, and key release bound to both |

Refused by design: request-path hooks in another process, code loaded into a daemon, and a second front door. Key stores that hold the daemon's keys, verifier evidence formats, seal strategies, authentication factors, storage engines and the datapath stay build-time and first party; key custody by another system is reached only through KMIP or an appliance. The extension contracts are `stable` at version 1 (`public-surface-stability`).

## 19. What a buyer can verify

Each feature is stated with the check a buyer runs against a deployment. A check holds once the rows beside it are built; a row with no project named is this repository's.

| Feature | Rows | What a buyer can verify |
|---|---|---|
| Nothing starts unmeasured or unadmitted | go-quicbaas `measured-launch`, `services`, `kubernetes-cri` | Push an unsigned image and try to run it: it never starts. Fetch the node's evidence and find the launch measurement of a running container. As cluster administrator, fail to widen the launch policy |
| Operator-blind secrets and disks | go-xkms `attested-key-release`; `confidential-node`, `sev-snp` | Read a volume from the host and find ciphertext. Change one byte of the node image and see every key release refused. Read a release record and find the evidence it names |
| The database, the key service, network policy and TLS termination inside the tenant's boundary | go-qrdb `serving-set-placement`; `confidential-node`, `service-ingress` | Capture traffic and storage on the host and at the provider's gateway and find no plaintext and no tenant key. Fetch the evidence of the node that serves the database |
| Verifiable deployment history | go-qrdb `verifiable-log`; go-xkms `transparency-log`; go-quicbaas `transparency-log` | Check the inclusion proof of a deployment offline. Compare two tree heads for consistency |
| Hard multi-tenancy | go-qrdb `tenant-isolated-by-default`; go-xkms `workload-identity`; `tenant` | Present tenant A's certificate to tenant B and see it refused. Find no route between the two VRFs and no node in common |
| An attestation API for auditors | go-xkms `attestation-verifier`; `attestation-api` | Run the published verifier on the auditor bundle, offline |
| Cluster keys never on disk | go-xkms `kubernetes-pki`, `kubernetes-kms-plugin`, `kubernetes-token-signer` | Search the control nodes for a private key file and find none. Rotate a key and see the new key identifier |
| One integrated system | `sdn`, `gateway`, `dns`, `ca`, `kms`, `registry` | Deploy a service and get an address, a DNS name, a certificate and a policy with no add-on installed |
| Network admission tied to attestation | `sdn`, `attestation`; go-xkms `continuous-attestation` | Break a node's measured state and watch it quarantined |
| One trust system from microcontrollers to confidential VMs | trusted-firmware's device attestation; go-xkey's phone key store; `sev-snp` | Enroll a device and a node through the same ACME flow and appraise both with one command |
| Post-quantum key exchange and signatures | go-quicraft `pq-key-exchange`; go-xkms `post-quantum`, `transparency-log` | Capture a Raft handshake and read the negotiated group. Generate an ML-DSA key and verify a signature. Post-quantum X.509 certificates and image signatures are not claimed |
| Kubernetes tooling with no nodes to manage and every Pod attested | plugin `quicbaas.kube`; `kubernetes-api` | Run `helm install` on a public chart against the API front, then fetch the evidence for its Pods |

## 20. Risks and open questions

| Risk | What bounds it |
|---|---|
| The CRI endpoint is the largest single piece and carries the trust claim of full Kubernetes; its streaming, log and stats surface is wide | The upstream CRI test suite, then the node conformance tests, then the conformance run (`kubernetes-conformance`). Until they pass, full Kubernetes is not offered |
| etcd fidelity: transaction and range semantics block the API server at once; watch, lease and compaction faults show only under load and failure | The upstream storage tests and a linearizability check under faults (go-qrdb `etcd-kubernetes-conformance`) before the API front is built on the store |
| Upstream cadence: three minors a year, each needing images, a conformance run and skew handling, for as long as full Kubernetes is offered | `kubernetes-upgrade`, `kubernetes-node-image`. The API front has the same cadence for three binaries only |
| Compatibility expectations: the API front refuses host-level features on purpose | The assess report and the published matrix ([§6.2](#62-assess-and-import), [§6.3](#63-api-front)) |
| The shared kernel on a node: a kernel escape exposes the keys released to that node | Nodes are per tenant; the per-unit class removes it at a cost ([§4.6](#46-claims-and-non-claims)) |
| Hardware: no confidential claim is made for a class before a node of that class passes its suites on a confidential VM of the class | `sev-snp`, `tdx`; [§14](#14-stages) |
| Dependency weight: the provider and controllers link the Kubernetes client libraries | They are in plugin `quicbaas.kube`, sandboxed and in its own repository, so no daemon links them. Whether they can run with only a sandboxed plugin's grant is settled in the plugin's own plan |
| CI budget: the upstream storage tests, the chart corpus and the conformance suite do not fit the pull-request budget | They are scheduled jobs ([§10](#10-the-kubernetes-build-tag)) |
| Scope: the stages are several times the size of any one project's current row set | [§14](#14-stages) is a build order; lower projects first |
| Build order: assess, import and the API front wait for the extension host | Stage 2 depends on the plugin rows of stage 6 ([§14](#14-stages)) |

Open, and each settled in the plan of the row that depends on it:

- Post-quantum X.509 certificates and image signatures: go-xkms `post-quantum` covers key generation and use; neither is claimed here.
- Whether the SEV-SNP derived-key protector binds to one processor as [§4.8](#48-recovery) assumes; its hardware round trip is open (`sev-snp`).
- How a measurement reaches a TDX runtime register behind the launch-register seam (go-quicbaas `measurement-register`, `tdx`).
- Whether a Helm chart is rendered by plugin `quicbaas.kube` or must arrive rendered.
- Outside facts each depending row's plan confirms against the source before it is accepted: the kubelet against any CRI endpoint and what the conformance suite needs of a node (node count, exec, host ports, privileged Pods); the minimum version of the external service-account signer; the limits of the virtual-node pattern (DaemonSets, node APIs, metrics); the terms of the upstream certification programme, which is not sought ([§4.6](#46-claims-and-non-claims)); the per-host limit on SEV-SNP guests; the Linux interfaces for SNP vTPMs and TDX register extension; which clouds expose SEV-SNP and TDX guests with the launch measurement under the tenant's control.
