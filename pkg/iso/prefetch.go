// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-trusted-platform.
//
// go-trusted-platform is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

package iso

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	tpconfig "github.com/jeremyhahn/go-trusted-platform/pkg/config"
	"github.com/jeremyhahn/go-trusted-platform/pkg/installer/alpine"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

// ErrPreFetchFailed indicates a pre-fetch operation failed.
type ErrPreFetchFailed struct {
	Operation string
	Reason    string
	Err       error
}

func (e *ErrPreFetchFailed) Error() string {
	if e.Err != nil {
		return fmt.Sprintf("pre-fetch %s failed: %s: %v", e.Operation, e.Reason, e.Err)
	}
	return fmt.Sprintf("pre-fetch %s failed: %s", e.Operation, e.Reason)
}

func (e *ErrPreFetchFailed) Unwrap() error {
	return e.Err
}

// ErrPackageNotFound indicates a package was not found in the repository.
type ErrPackageNotFound struct {
	Package string
}

func (e *ErrPackageNotFound) Error() string {
	return fmt.Sprintf("package not found: %s", e.Package)
}

// errIndexAbsent is a mirror's 404 for an APKINDEX: it does not carry the
// repository, as opposed to failing to serve it.
var errIndexAbsent = errors.New("the mirror has no such APKINDEX")

// ErrAPKINDEXFailed indicates APKINDEX generation or retrieval failed.
type ErrAPKINDEXFailed struct {
	Repository string
	Err        error
}

func (e *ErrAPKINDEXFailed) Error() string {
	if e.Err != nil {
		return fmt.Sprintf("APKINDEX operation failed for repository %s: %v", e.Repository, e.Err)
	}
	return fmt.Sprintf("APKINDEX operation failed for repository %s", e.Repository)
}

func (e *ErrAPKINDEXFailed) Unwrap() error {
	return e.Err
}

// PreFetchConfig holds configuration for pre-fetching packages.
type PreFetchConfig struct {
	Mirror       string // Alpine mirror URL
	Version      string // Alpine major.minor for APK repos (e.g., "3.22")
	FullVersion  string // Full Alpine version for release tarballs (e.g., "3.22.2")
	Architecture string // Architecture (e.g., "x86_64")
	WorkDir      string // Work directory for downloads
	ISODir       string // ISO directory where packages will be placed

	// Feature flags from ISOBuildConfig
	FIPS          bool
	EnableFIDO2   bool
	FilesystemLVM bool
	IMAEnabled    bool

	// IMA audit logging flag
	IMAAuditEnabled bool

	// User-specified additional packages
	ExtraPackages []string

	// KernelPackage is the apk kernel package to prefetch when not in FIPS
	// mode (default linux-lts; linux-rpi for a Raspberry Pi target).
	KernelPackage string
	// SkipKernel leaves the kernel package out of the prefetch: the media
	// carries a platform-built kernel instead (InstallerOverrides.KernelArtifactsDir).
	SkipKernel bool

	// PlatformAPKDir, when set, is the build/docker/strongswan-builder output
	// the media carries the overlay's IPsec packages from: the platform-built
	// apks are copied from it, and the packages they need from the mirror are
	// prefetched with them. See PlatformPackages.
	PlatformAPKDir string

	// GatewayRole adds the gateway's packages (tpconfig.GatewaydPackagesFor
	// the kernel package):
	// the bundled platform config enables the gateway role.
	GatewayRole bool
}

// defaultKernelPackage is the Alpine kernel package the platform installs
// unless a target names another.
const defaultKernelPackage = "linux-lts"

// kernelPackage returns the configured kernel package or the default.
func (c *PreFetchConfig) kernelPackage() string {
	if c.KernelPackage == "" {
		return defaultKernelPackage
	}
	return c.KernelPackage
}

// apkPackageEntry represents a parsed package entry from APKINDEX.
type apkPackageEntry struct {
	Name         string
	Version      string
	Architecture string
	Size         int64
	Checksum     string
	Dependencies []string
	Provides     []string
	// RawBlock holds the verbatim upstream APKINDEX entry (newline-separated
	// lines). Used to re-emit the entry into our generated APKINDEX without
	// re-synthesizing fields (description, install size, control-segment
	// checksum, soname versions, etc.) which apk's signature/dependency
	// resolver verifies byte-for-byte.
	RawBlock string
	// LocalPath is where a platform-built apk lives on the build host
	// (PreFetchConfig.PlatformAPKDir); empty for a package of the mirror.
	LocalPath string
}

// PreFetchBuilder handles pre-fetching of APK packages for air-gapped installation.
type PreFetchBuilder struct {
	config     *PreFetchConfig
	apkManager *alpine.APKManager
	logger     *logging.Logger

	// Cached package index (package name -> entry)
	packageIndex map[string]*apkPackageEntry
}

// NewPreFetchBuilder creates a new PreFetchBuilder.
func NewPreFetchBuilder(config *PreFetchConfig, logger *logging.Logger) *PreFetchBuilder {
	return &PreFetchBuilder{
		config:       config,
		apkManager:   alpine.NewAPKManager(config.Mirror, config.Version, config.Architecture, config.WorkDir, nil),
		logger:       logger,
		packageIndex: make(map[string]*apkPackageEntry),
	}
}

// CollectRequiredPackages returns the list of all packages needed for installation
// based on the provided configuration.
func CollectRequiredPackages(config *PreFetchConfig) []string {
	packages := []string{
		// Base packages
		"alpine-base",
		"e2fsprogs",
		"e2fsprogs-extra",
		"dosfstools",
		"device-mapper",
		"device-mapper-udev",
		"dracut",
		"dracut-modules-network",
		"musl-fts",
		"binutils",
		"systemd-efistub",
		"kmod",
		"gcompat",
		"libc6-compat",
		"ca-certificates",

		// Autoinstall packages (must be available offline)
		"parted",
		"util-linux",
		"eudev",
		"openssl-dev",

		// Transitive .so providers required by the autoinstall packages.
		// apk's "so:libfoo.so.N" virtual deps must be satisfied explicitly
		// when the builder doesn't recursively resolve them — without
		// these, `apk add parted lvm2 ...` fails with "unable to select
		// packages" against the offline repo.
		"libaio",                   // lvm2 -> so:libaio.so.1
		"device-mapper-libs",       // parted/lvm2/device-mapper -> so:libdevmapper.so.1.02
		"device-mapper-event-libs", // lvm2 -> so:libdevmapper-event.so.1.02
		"kmod-libs",                // eudev -> so:libkmod.so.2
		"xz-libs",                  // kmod -> so:liblzma.so.5
		"zstd-libs",                // kmod -> so:libzstd.so.1
		"readline",                 // parted -> so:libreadline.so.8
		"ncurses-libs",             // readline -> so:libncursesw.so.6 (transitive)

		// Additional packages installed by pkg/installer/alpine.go
		// InstallPackages() and the platform's post-install network/SSH steps.
		// All must resolve from the offline prefetch repo because production
		// nodes may not have upstream egress at first boot.
		"openssh",
		"openssh-server",
		"openssh-server-common-openrc",
		"openssh-client",
		"dnsmasq",
		"dnsmasq-openrc",
		"curl",
		"wget",
		"vim",
		"htop",
		"lsblk",
		"softhsm",
		"openvswitch",
		"openvswitch-openrc",
		"tpm2-tools",
		"tpm2-tss",
		"tpm2-tss-tcti-device",

		// chrony is the platform's time daemon. Time is a trust
		// primitive here: TPM attestation freshness, ACME (RFC 8555)
		// issuance, DANE/DNSSEC signature windows, and JWT exp/nbf all
		// silently misbehave on a node whose clock has drifted. A node
		// that installs without chrony boots on whatever the RTC says —
		// node-02 came up two years slow — so the package and its
		// OpenRC init script MUST resolve from the offline repo.
		"chrony",
		"chrony-openrc",

		// busybox triplet — the minirootfs always ships busybox + busybox-binsh
		// (and typically busybox-suid is pulled in by alpine-base). We must
		// include matching versions of all three in the prefetch so apk's
		// resolver can upgrade them atomically inside the chroot. Otherwise
		// the install fails with `breaks: busybox-suid-r20[busybox=r20]` or
		// `breaks: busybox-binsh-r19[busybox=r19]` depending on which
		// transitive dep happens to be picked. The dep resolver does NOT
		// guarantee binsh is included by default — gateway templates pull in
		// busybox-ifupdown instead, leaving binsh behind.
		"busybox",
		"busybox-binsh",
		"busybox-suid",

		// Networking helpers required by ifupdown-ng when the platform
		// config declares bridges or bonds. Without these, the chroot
		// install fails with `bridge (no such package): required by:
		// ifupdown-ng[bridge]` even though we never use Linux bridges
		// directly (OVS handles bridging). They also satisfy
		// `ifupdown-ng[bonding]` and `ifupdown-ng[ifenslave]` recommends.
		// ifupdown-ng is required because busybox's built-in /sbin/ifup
		// does NOT parse CIDR in `address X.X.X.X/24` lines and bails
		// with `ifup: don't have all variables for X/inet`. ifupdown-ng
		// handles CIDR natively. Without ifupdown-ng installed, /sbin/ifup
		// resolves to busybox's variant and the static eth0 stanza fails
		// to bring up the management interface on first boot.
		"ifupdown-ng",
		"bridge",
		"bridge-utils",
		"ifenslave",

		// efibootmgr is required by the platform installer's
		// configureUEFIBoot step (pkg/installer/uefi.go) to register
		// a `Linux Boot Manager` entry in UEFI NVRAM that points at
		// the installed UKI. Without this, after the install media is
		// detached the BIOS has no UEFI entry to boot, falls through
		// to the default boot order (PXE first on Supermicro X10),
		// gets `PXE-E79`, and reaches `Reboot and Select proper Boot
		// device`. The /EFI/BOOT/BOOTX64.EFI fallback isn't always in
		// the default order on these boards.
		"efibootmgr",

		// Kerberos runtime — apk pulls openssh-client-krb5 as a
		// transitive dep of the openssh meta-package, and that needs
		// so:libgssapi_krb5.so.2 from krb5-libs. Without it the
		// chroot install fails with `so:libgssapi_krb5.so.2 (no such
		// package)`. The post-install scripts that touch sshd_config
		// then bail because openssh never installed.
		"krb5-libs",
		"krb5-conf",
		"libcom_err",
		"libverto",
	}

	// Add kernel only if NOT in FIPS mode
	// When FIPS is enabled, we use a custom-built FIPS kernel instead
	if !config.FIPS {
		if !config.SkipKernel {
			packages = append(packages, config.kernelPackage())
		}
		// linux-lts depends on the virtual `linux-firmware-any`, which can
		// be satisfied by linux-firmware (full set), linux-firmware-none
		// (headless stub), or any individual linux-firmware-<driver>.
		// Our dependency resolver picks the first provider it finds in
		// APKINDEX order, which on Alpine 3.22+ ends up at
		// linux-firmware-ath12k. ath12k declares an exact-version
		// dependency on linux-firmware-ath11k=<same-version> that APK's
		// strict resolver rejects at chroot-install time with
		// "linux-firmware-ath11k (no such package)" — even though ath11k
		// is in the upstream repo, the exact-version constraint can't be
		// satisfied from the prefetch set alone, and our installs are
		// offline so apk can't reach upstream to negotiate.
		//
		// Explicitly include linux-firmware-none — a 0-byte stub that
		// provides linux-firmware-any. APK's resolver prefers explicit
		// installs over auto-picked providers, so this avoids the
		// ath12k→ath11k chain entirely. Our X10 servers have no wifi
		// drivers anyway; the Intel NIC firmware (i40e/ixgbe) is in
		// linux-lts itself, not in the linux-firmware-* split.
		packages = append(packages, "linux-firmware-none")
		// High-speed NIC firmware for 100/200/400G parts. mlx5_core
		// (ConnectX-4..7 / BlueField) runs from on-board flash but
		// mlxfw/devlink flashing and BlueField/mlxsw operation read
		// /lib/firmware/mellanox (linux-firmware-mellanox); Broadcom
		// NetXtreme II (bnx2/bnx2x) needs its /lib/firmware/bnx2*
		// blobs at ifup; bnxt_en itself boots from NVRAM flash. These
		// subpackages provide linux-firmware-any with zero transitive
		// deps (verified against the v3.22 APKINDEX), so they cannot
		// re-trigger the exact-version resolver failure above.
		packages = append(packages,
			"linux-firmware-mellanox",
			"linux-firmware-bnx2",
			"linux-firmware-bnx2x",
		)
	}

	// Add LVM packages if filesystem type is LVM
	if config.FilesystemLVM {
		packages = append(packages, "lvm2", "lvm2-openrc")
	}

	// Add FIDO2 packages if FIDO2 support is enabled
	if config.EnableFIDO2 {
		packages = append(packages,
			"libfido2",
			"fido2",
			"coreutils",
		)
	}

	// Add IMA packages if IMA is enabled
	if config.IMAEnabled {
		packages = append(packages,
			"ima-evm-utils",
			"keyutils",
			"attr",
		)

		// Add audit packages if IMA audit logging is enabled
		if config.IMAAuditEnabled {
			packages = append(packages, "audit", "audit-openrc")
		}
	}

	return append(packages, config.installedPackages()...)
}

// installedPackages are the packages the media carries for the installed
// system beyond the base set the installer installs on its own: the
// overlay's IPsec transport, a gateway's Jool translator and the target's
// extra packages. The prefetch fetches exactly this list and the installer
// configuration the media bakes installs exactly this list, so a package
// cannot be fetched and then left out of the install (#689, #603).
func (c *PreFetchConfig) installedPackages() []string {
	var packages []string
	// The overlay's IPsec transport, when the media carries it.
	if c.PlatformAPKDir != "" {
		packages = append(packages, PlatformPackages()...)
	}
	// A gateway's Jool translator (#603). Each module package depends on
	// one exact kernel build, so the module follows the kernel package
	// (jool-modules-lts with linux-lts, jool-modules-rpi with linux-rpi);
	// a kernel with no module package gets none rather than a second kernel.
	packages = append(packages, c.gatewayPackages()...)
	return append(packages, c.ExtraPackages...)
}

// gatewayPackages is the gateway's Jool list (module, tools, openrc) when the
// build installs it, nil otherwise.
func (c *PreFetchConfig) gatewayPackages() []string {
	if c.GatewayRole && !c.FIPS && !c.SkipKernel {
		return tpconfig.GatewaydPackagesFor(c.kernelPackage())
	}
	return nil
}

// BuildLocalRepository downloads all packages and creates a local APK repository in the ISO.
func (b *PreFetchBuilder) BuildLocalRepository(ctx context.Context) error {
	b.logger.Info("[PREFETCH] Starting local repository build",
		"mirror", b.config.Mirror,
		"version", b.config.Version,
		"arch", b.config.Architecture)

	// Collect all required packages
	packages := CollectRequiredPackages(b.config)
	b.logger.Info("[PREFETCH] Collected required packages", "count", len(packages))

	// Download and parse APKINDEX to resolve dependencies
	if err := b.loadPackageIndex(ctx); err != nil {
		return &ErrPreFetchFailed{
			Operation: "load_index",
			Reason:    "failed to load package index",
			Err:       err,
		}
	}

	// A package the build names in extra_packages is installed offline from
	// this repository, so one the mirror does not carry fails the build
	// (#353): warning past it marked an incomplete repository as the node's
	// only package source. Missing transitive dependencies are still only
	// warned on, as they may be virtual names no index entry provides. A
	// name is a package's own or one an index entry provides (cmd:<x>,
	// so:<x>, pc:<x>), as apk add accepts; the providing package is carried.
	for _, name := range b.config.ExtraPackages {
		if b.findPackage(name) == nil {
			return &ErrPreFetchFailed{
				Operation: "resolve_packages",
				Reason:    "extra_packages names a package the mirror does not carry (no index entry has that name or provides it)",
				Err:       &ErrPackageNotFound{Package: name},
			}
		}
	}

	// A gateway installs Jool offline from this repository, so a missing
	// package or a module built for another kernel fails the build here,
	// before anything is downloaded and before the marker is written,
	// rather than at install.
	if err := b.checkGatewayJool(); err != nil {
		return err
	}

	// Resolve all dependencies
	allPackages, err := b.resolveAllDependencies(packages)
	if err != nil {
		return &ErrPreFetchFailed{
			Operation: "resolve_dependencies",
			Reason:    "failed to resolve package dependencies",
			Err:       err,
		}
	}
	b.logger.Info("[PREFETCH] Resolved all dependencies", "total_packages", len(allPackages))

	// Create directory structure: isoDir/apks-prefetch/{arch}/
	// Use a separate directory to avoid overwriting the Alpine base repository at apks/{arch}/
	packagesDir := filepath.Join(b.config.ISODir, "apks-prefetch", b.config.Architecture)
	if err := os.MkdirAll(packagesDir, 0755); err != nil {
		return &ErrPreFetchFailed{
			Operation: "create_directory",
			Reason:    fmt.Sprintf("failed to create packages directory: %s", packagesDir),
			Err:       err,
		}
	}

	// Download all packages
	if err := b.downloadPackages(ctx, allPackages, packagesDir); err != nil {
		return &ErrPreFetchFailed{
			Operation: "download_packages",
			Reason:    "failed to download packages",
			Err:       err,
		}
	}

	// Generate APKINDEX.tar.gz
	if err := b.GenerateAPKINDEX(ctx, packagesDir); err != nil {
		return &ErrPreFetchFailed{
			Operation: "generate_apkindex",
			Reason:    "failed to generate APKINDEX",
			Err:       err,
		}
	}

	// Fetch the alpine-minirootfs tarball into the ISO so the installer's
	// InstallBase step can extract it without network access. The pkg
	// installer (pkg/installer/alpine.go) probes /media/cdrom for this
	// file before falling back to the upstream mirror.
	if err := b.fetchMinirootfs(ctx); err != nil {
		return &ErrPreFetchFailed{
			Operation: "fetch_minirootfs",
			Reason:    "failed to fetch alpine minirootfs tarball",
			Err:       err,
		}
	}

	// Drop a marker file at the ISO root so the installer's
	// hasPreFetchedPackages() probe returns true and the chroot apk
	// configuration uses the embedded apks-prefetch repo instead of the
	// upstream mirror.
	markerPath := filepath.Join(b.config.ISODir, ".pre-fetch")
	if err := writeWholeFile(ctx, markerPath, 0o644, func(out *os.File) error {
		_, err := out.WriteString("v1\n")
		return err
	}); err != nil {
		return &ErrPreFetchFailed{
			Operation: "write_marker",
			Reason:    fmt.Sprintf("failed to write pre-fetch marker: %s", markerPath),
			Err:       err,
		}
	}

	b.logger.Info("[PREFETCH] Local repository build complete",
		"packages_dir", packagesDir,
		"total_packages", len(allPackages))

	return nil
}

// checkGatewayJool refuses a gateway build whose index lacks the kernel or a
// Jool package, or whose Jool module is not built for the kernel the index
// carries. An Alpine kernel module package depends on one exact kernel build
// (D:linux-lts=<version>); a module with no such constraint proves no pair
// and is refused too. Each must be a package of that name: the index parser
// drops the version a virtual provide carries, so a package that only provides
// the name proves nothing about its version. A build with no gateway list is
// not checked.
func (b *PreFetchBuilder) checkGatewayJool() error {
	jool := b.config.gatewayPackages()
	if len(jool) == 0 {
		return nil
	}
	kernelName := b.config.kernelPackage()
	for _, name := range append([]string{kernelName}, jool...) {
		if b.packageIndex[name] == nil {
			return &ErrPreFetchFailed{
				Operation: "resolve_packages",
				Reason:    "the gateway's Jool translator needs a package the mirror does not carry (main and community indexes)",
				Err:       &ErrPackageNotFound{Package: name},
			}
		}
	}
	kernel := b.packageIndex[kernelName]
	module := b.packageIndex[jool[0]]
	needed, ok := exactDependencyVersion(module.RawBlock, kernelName)
	if !ok {
		return &ErrPreFetchFailed{
			Operation: "resolve_packages",
			Reason: fmt.Sprintf("%s %s has no exact %s dependency, so nothing proves it matches kernel %s",
				module.Name, module.Version, kernelName, kernel.Version),
		}
	}
	if needed != kernel.Version {
		return &ErrPreFetchFailed{
			Operation: "resolve_packages",
			Reason: fmt.Sprintf("%s %s needs %s=%s but the mirror carries %s %s",
				module.Name, module.Version, kernelName, needed, kernelName, kernel.Version),
		}
	}
	return nil
}

// exactDependencyVersion returns the version of an exact "<name>=<version>"
// dependency on the D: line of a raw APKINDEX entry.
func exactDependencyVersion(rawBlock, name string) (string, bool) {
	for _, line := range strings.Split(rawBlock, "\n") {
		deps, ok := strings.CutPrefix(line, "D:")
		if !ok {
			continue
		}
		for _, dep := range strings.Fields(deps) {
			if version, ok := strings.CutPrefix(dep, name+"="); ok && version != "" {
				return version, true
			}
		}
	}
	return "", false
}

// fetchMinirootfs downloads the alpine-minirootfs-<ver>-<arch>.tar.gz tarball
// into the ISO root so the installer can unpack the base system offline.
// The file lives at /alpine-minirootfs-<ver>-<arch>.tar.gz on the ISO; the
// installer probes /media/cdrom for that exact name.
func (b *PreFetchBuilder) fetchMinirootfs(ctx context.Context) error {
	// Alpine mirrors use major.minor in the path (e.g. v3.22) but include
	// the full version in the tarball name (alpine-minirootfs-3.22.2-x86_64.tar.gz).
	// b.config.Version holds major.minor; FullVersion holds the full version
	// when the caller knows it (else fall back to Version).
	majorMinor := b.config.Version
	fullVersion := b.config.FullVersion
	if fullVersion == "" {
		fullVersion = b.config.Version
	}

	tarballName := fmt.Sprintf("alpine-minirootfs-%s-%s.tar.gz", fullVersion, b.config.Architecture)
	tarballURL := fmt.Sprintf("%s/v%s/releases/%s/%s",
		strings.TrimSuffix(b.config.Mirror, "/"), majorMinor, b.config.Architecture, tarballName)
	destPath := filepath.Join(b.config.ISODir, tarballName)

	b.logger.Info("[PREFETCH] Fetching alpine minirootfs",
		"url", tarballURL, "dest", destPath)

	n, err := b.downloadFile(ctx, tarballURL, destPath)
	if err != nil {
		return err
	}

	b.logger.Info("[PREFETCH] alpine minirootfs cached on ISO",
		"path", destPath, "bytes", n)
	return nil
}

// GenerateAPKINDEX creates APKINDEX.tar.gz from downloaded packages.
func (b *PreFetchBuilder) GenerateAPKINDEX(ctx context.Context, packagesDir string) error {
	b.logger.Info("[PREFETCH] Generating APKINDEX.tar.gz", "dir", packagesDir)

	// Collect all APK files in the directory
	apkFiles, err := filepath.Glob(filepath.Join(packagesDir, "*.apk"))
	if err != nil {
		return &ErrAPKINDEXFailed{
			Repository: packagesDir,
			Err:        err,
		}
	}

	if len(apkFiles) == 0 {
		return &ErrAPKINDEXFailed{
			Repository: packagesDir,
			Err:        &MessageError{Msg: fmt.Sprintf("no APK files found in %s", packagesDir)},
		}
	}

	// Build APKINDEX content
	var indexContent strings.Builder
	for _, apkFile := range apkFiles {
		select {
		case <-ctx.Done():
			return &ErrPreFetchFailed{
				Operation: "generate_apkindex",
				Reason:    "context cancelled",
				Err:       ctx.Err(),
			}
		default:
		}

		entry, err := b.extractPackageMetadata(apkFile)
		if err != nil {
			// Skipping a single malformed package is deliberate. Skipping
			// because this build cannot compute the index checksum at all is
			// not: every package would be skipped, an empty APKINDEX written,
			// and success reported for an unusable offline repository. Fail
			// closed on that one.
			if isFIPSChecksumRefusal(err) {
				return err
			}
			// Nor is skipping a platform-built package: the install config
			// asks for it by name, so the media would not install.
			if b.isPlatformAPK(apkFile) {
				return &ErrPlatformAPKInvalid{Path: apkFile, Reason: "cannot be indexed", Err: err}
			}
			b.logger.Warn("[PREFETCH] Failed to extract metadata from package",
				"file", apkFile, "error", err)
			continue
		}

		// Prefer the verbatim upstream APKINDEX entry. apk verifies the C:
		// checksum against the SHA1 of the package's CONTROL segment (the
		// 2nd gzip stream of the .apk), not the whole file. Synthesizing
		// our own entry with a whole-file SHA1 produces "BAD signature"
		// errors at install time. The upstream entry also carries fields
		// (description, install size, soname versions, build timestamp)
		// that apk's resolver expects.
		if upstream, ok := b.packageIndex[entry.Name]; ok && upstream.RawBlock != "" {
			indexContent.WriteString(upstream.RawBlock)
			indexContent.WriteString("\n") // blank-line separator
			continue
		}

		// Fallback: package not present in upstream index. Emit our own
		// best-effort entry. This is reachable only for packages that
		// were placed in the prefetch directory but not in any of the
		// upstream APKINDEX files we loaded — which would itself be a
		// bug in the resolver.
		b.logger.Warn("[PREFETCH] Package missing from upstream APKINDEX, emitting synthetic entry",
			"package", entry.Name)
		fmt.Fprintf(&indexContent, "C:%s\n", entry.Checksum)
		fmt.Fprintf(&indexContent, "P:%s\n", entry.Name)
		fmt.Fprintf(&indexContent, "V:%s\n", entry.Version)
		fmt.Fprintf(&indexContent, "A:%s\n", entry.Architecture)
		fmt.Fprintf(&indexContent, "S:%d\n", entry.Size)
		fmt.Fprintf(&indexContent, "I:%d\n", entry.Size)
		fmt.Fprintf(&indexContent, "T:%s\n", entry.Name)
		if len(entry.Dependencies) > 0 {
			fmt.Fprintf(&indexContent, "D:%s\n", strings.Join(entry.Dependencies, " "))
		}
		if len(entry.Provides) > 0 {
			fmt.Fprintf(&indexContent, "p:%s\n", strings.Join(entry.Provides, " "))
		}
		indexContent.WriteString("\n") // Empty line separates packages
	}

	// Create APKINDEX.tar.gz
	apkIndexPath := filepath.Join(packagesDir, "APKINDEX.tar.gz")
	if err := writeWholeFile(ctx, apkIndexPath, 0o644, func(out *os.File) error {
		return writePackageIndex(out, []byte(indexContent.String()))
	}); err != nil {
		return &ErrAPKINDEXFailed{
			Repository: packagesDir,
			Err:        err,
		}
	}

	b.logger.Info("[PREFETCH] APKINDEX.tar.gz generated successfully",
		"path", apkIndexPath,
		"packages", len(apkFiles))

	return nil
}

// writePackageIndex writes index to w as the APKINDEX member of a gzipped tar.
func writePackageIndex(w io.Writer, index []byte) error {
	gzWriter := gzip.NewWriter(w)
	tarWriter := tar.NewWriter(gzWriter)

	header := &tar.Header{
		Name:    "APKINDEX",
		Size:    int64(len(index)),
		Mode:    0644,
		ModTime: time.Now(),
	}
	if err := tarWriter.WriteHeader(header); err != nil {
		return err
	}
	if _, err := tarWriter.Write(index); err != nil {
		return err
	}
	// Both writers keep data back until they are closed.
	if err := tarWriter.Close(); err != nil {
		return err
	}
	return gzWriter.Close()
}

// loadPackageIndex downloads and parses the mirror's main and community
// indexes, and the platform's own when it has one, into a fresh index: a
// builder used again keeps no entry of an earlier load.
func (b *PreFetchBuilder) loadPackageIndex(ctx context.Context) error {
	b.logger.Info("[PREFETCH] Loading package index from mirror")
	b.packageIndex = make(map[string]*apkPackageEntry)

	// Download APKINDEX for main repository
	mainIndexURL := fmt.Sprintf("%s/v%s/main/%s/APKINDEX.tar.gz",
		b.config.Mirror, b.config.Version, b.config.Architecture)

	if err := b.downloadAndParseIndex(ctx, mainIndexURL); err != nil {
		return &ErrAPKINDEXFailed{
			Repository: "main",
			Err:        err,
		}
	}

	// Download APKINDEX for community repository
	communityIndexURL := fmt.Sprintf("%s/v%s/community/%s/APKINDEX.tar.gz",
		b.config.Mirror, b.config.Version, b.config.Architecture)

	if err := b.downloadAndParseIndex(ctx, communityIndexURL); err != nil {
		// A mirror without a community repository is used as it is. One that
		// fails to serve it is not: every community package would be left
		// off the media and the build would still report success.
		if !errors.Is(err, errIndexAbsent) {
			return &ErrAPKINDEXFailed{
				Repository: "community",
				Err:        err,
			}
		}
		b.logger.Warn("[PREFETCH] The mirror has no community repository", "url", communityIndexURL)
	}

	if b.config.PlatformAPKDir != "" {
		if err := b.loadPlatformIndex(); err != nil {
			return err
		}
	}

	b.logger.Info("[PREFETCH] Package index loaded", "packages", len(b.packageIndex))

	return nil
}

// downloadAndParseIndex downloads and parses a single APKINDEX file.
func (b *PreFetchBuilder) downloadAndParseIndex(ctx context.Context, indexURL string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, indexURL, nil)
	if err != nil {
		return err
	}

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return &WrappedError{Msg: "failed to download " + indexURL, Err: errIndexAbsent}
	}
	if resp.StatusCode != http.StatusOK {
		return &MessageError{Msg: fmt.Sprintf("failed to download APKINDEX: HTTP %d", resp.StatusCode)}
	}

	return b.parseIndexArchive(resp.Body)
}

// parseIndexArchive parses the APKINDEX inside an APKINDEX.tar.gz stream.
func (b *PreFetchBuilder) parseIndexArchive(r io.Reader) error {
	gzReader, err := gzip.NewReader(r)
	if err != nil {
		return err
	}
	defer gzReader.Close()

	tarReader := tar.NewReader(gzReader)
	for {
		header, err := tarReader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}

		if header.Name == "APKINDEX" {
			return b.parseAPKINDEXContent(tarReader)
		}
	}

	return &MessageError{Msg: "APKINDEX file not found in archive"}
}

// parseAPKINDEXContent parses the APKINDEX content and populates the package index.
func (b *PreFetchBuilder) parseAPKINDEXContent(r io.Reader) error {
	// Use a larger buffer to handle long lines (some Alpine packages have
	// long dependency or provides lines that exceed Scanner's 64KiB default).
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	var current *apkPackageEntry
	var rawLines []string

	for scanner.Scan() {
		line := scanner.Text()

		// Empty line indicates end of package entry
		if line == "" {
			if current != nil && current.Name != "" {
				current.RawBlock = strings.Join(rawLines, "\n") + "\n"
				b.packageIndex[current.Name] = current
			}
			current = nil
			rawLines = rawLines[:0]
			continue
		}

		if len(line) < 2 {
			continue
		}

		key := line[0]
		value := line[2:]

		if current == nil {
			current = &apkPackageEntry{}
		}
		rawLines = append(rawLines, line)

		switch key {
		case 'P': // Package name
			current.Name = value
		case 'V': // Version
			current.Version = value
		case 'A': // Architecture
			current.Architecture = value
		case 'S': // Package size
			var size int64
			fmt.Sscanf(value, "%d", &size)
			current.Size = size
		case 'C': // Checksum
			current.Checksum = value
		case 'D': // Dependencies
			deps := strings.Fields(value)
			for _, dep := range deps {
				// Strip version constraints (e.g., "foo>=1.0" -> "foo")
				depName := stripVersionConstraint(dep)
				if depName != "" && !strings.HasPrefix(depName, "!") {
					current.Dependencies = append(current.Dependencies, depName)
				}
			}
		case 'p': // Provides
			provides := strings.Fields(value)
			for _, prov := range provides {
				provName := stripVersionConstraint(prov)
				if provName != "" {
					current.Provides = append(current.Provides, provName)
				}
			}
		}
	}

	// Handle last entry
	if current != nil && current.Name != "" {
		current.RawBlock = strings.Join(rawLines, "\n") + "\n"
		b.packageIndex[current.Name] = current
	}

	return scanner.Err()
}

// stripVersionConstraint removes version constraints from dependency names.
// For example: "foo>=1.0" -> "foo", "bar<2.0" -> "bar"
func stripVersionConstraint(dep string) string {
	// Handle negation
	if strings.HasPrefix(dep, "!") {
		return ""
	}

	// Find first version operator
	for i, c := range dep {
		if c == '>' || c == '<' || c == '=' || c == '~' {
			return dep[:i]
		}
	}
	return dep
}

// resolveAllDependencies resolves all dependencies for the given packages. It
// returns the names of the packages themselves, never a name one provides, so
// what is downloaded is exactly what was resolved.
func (b *PreFetchBuilder) resolveAllDependencies(packages []string) ([]string, error) {
	resolved := make(map[string]bool)
	visited := make(map[string]bool)
	requested := make(map[string]bool, len(packages))
	for _, name := range packages {
		requested[name] = true
	}

	var resolve func(pkgName string) error
	resolve = func(pkgName string) error {
		// Check if already resolved or being visited (cycle detection)
		if resolved[pkgName] {
			return nil
		}
		if visited[pkgName] {
			// Cycle detected, but we allow it (just stop recursion)
			return nil
		}
		visited[pkgName] = true

		// Find package in index
		pkg := b.findProvider(pkgName, requested)
		if pkg == nil {
			b.logger.Warn("[PREFETCH] Package not found in index, skipping",
				"package", pkgName)
			return nil
		}

		// Resolve dependencies first
		for _, dep := range pkg.Dependencies {
			if err := resolve(dep); err != nil {
				return err
			}
		}

		resolved[pkg.Name] = true
		return nil
	}

	// Resolve each requested package
	for _, pkg := range packages {
		if err := resolve(pkg); err != nil {
			return nil, err
		}
	}

	// Convert map to sorted slice
	result := make([]string, 0, len(resolved))
	for pkg := range resolved {
		result = append(result, pkg)
	}
	sort.Strings(result)

	return result, nil
}

// findPackage finds a package by name, checking direct name and provides.
func (b *PreFetchBuilder) findPackage(name string) *apkPackageEntry {
	return b.findProvider(name, nil)
}

// findProvider finds the package of that name, or else one that provides it:
// a requested package first, then the first by name, so that two builds from
// one index carry the same packages.
func (b *PreFetchBuilder) findProvider(name string, requested map[string]bool) *apkPackageEntry {
	if pkg, ok := b.packageIndex[name]; ok {
		return pkg
	}

	var best *apkPackageEntry
	for _, pkg := range b.packageIndex {
		if !slices.Contains(pkg.Provides, name) {
			continue
		}
		switch {
		case best == nil:
			best = pkg
		case requested[pkg.Name] != requested[best.Name]:
			if requested[pkg.Name] {
				best = pkg
			}
		case pkg.Name < best.Name:
			best = pkg
		}
	}
	return best
}

// downloadPackages downloads all packages to the specified directory.
// FetchPackages downloads the named packages and their dependencies from
// the configured mirror into destDir, from the same index and with the
// same verification as the media prefetch. A named package the index does
// not carry is ErrPackageNotFound. It is what a boot server uses to stage
// a Raspberry Pi's firmware set without building an image.
func (b *PreFetchBuilder) FetchPackages(ctx context.Context, packages []string, destDir string) error {
	// The constructor makes an empty index; it is loaded on first use.
	if len(b.packageIndex) == 0 {
		if err := b.loadPackageIndex(ctx); err != nil {
			return err
		}
	}
	for _, name := range packages {
		if b.findPackage(name) == nil {
			return &ErrPackageNotFound{Package: name}
		}
	}
	all, err := b.resolveAllDependencies(packages)
	if err != nil {
		return &ErrPreFetchFailed{Operation: "resolve_dependencies", Reason: "failed to resolve package dependencies", Err: err}
	}
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		return &ErrPreFetchFailed{Operation: "create_directory", Reason: "failed to create " + destDir, Err: err}
	}
	return b.downloadPackages(ctx, all, destDir)
}

func (b *PreFetchBuilder) downloadPackages(ctx context.Context, packages []string, destDir string) error {
	b.logger.Info("[PREFETCH] Downloading packages", "count", len(packages), "dest", destDir)

	downloaded := 0
	for _, pkgName := range packages {
		select {
		case <-ctx.Done():
			return &ErrPreFetchFailed{
				Operation: "download_packages",
				Reason:    "context cancelled",
				Err:       ctx.Err(),
			}
		default:
		}

		pkg := b.findPackage(pkgName)
		if pkg == nil {
			b.logger.Warn("[PREFETCH] Package not found, skipping", "package", pkgName)
			continue
		}

		if err := b.downloadPackage(ctx, pkg, destDir); err != nil {
			return &ErrPreFetchFailed{
				Operation: "download_package",
				Reason:    fmt.Sprintf("failed to download %s", pkgName),
				Err:       err,
			}
		}

		downloaded++
		if downloaded%10 == 0 {
			b.logger.Info("[PREFETCH] Download progress",
				"downloaded", downloaded,
				"total", len(packages))
		}
	}

	b.logger.Info("[PREFETCH] All packages downloaded", "count", downloaded)
	return nil
}

// downloadPackage downloads a single package to the destination directory.
func (b *PreFetchBuilder) downloadPackage(ctx context.Context, pkg *apkPackageEntry, destDir string) error {
	filename := fmt.Sprintf("%s-%s.apk", pkg.Name, pkg.Version)
	destPath := filepath.Join(destDir, filename)

	// A platform-built apk comes from the builder output, not a mirror. It is
	// copied every time, never taken from a reused directory: a rebuild keeps
	// its version and pkgrel, so a file of that name may be an earlier build.
	// The copy is then checked against the builder's index entry.
	if pkg.LocalPath != "" {
		if err := copyLocalPackage(ctx, pkg.LocalPath, destPath); err != nil {
			return err
		}
		return verifyPlatformAPK(destPath, pkg)
	}

	// Check if already downloaded. Only a regular file is a package: anything
	// else would be left out of the index, and the repository would lack it.
	info, err := os.Lstat(destPath)
	if err == nil {
		if !info.Mode().IsRegular() {
			return &MessageError{Msg: destPath + " exists and is not a regular file"}
		}
		b.logger.Debug("[PREFETCH] Package already exists, skipping",
			"package", pkg.Name)
		return nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return err
	}

	// Try main repository first, then community
	repos := []string{"main", "community"}
	var lastErr error

	for _, repo := range repos {
		url := fmt.Sprintf("%s/v%s/%s/%s/%s",
			b.config.Mirror, b.config.Version, repo, b.config.Architecture, filename)

		if _, err := b.downloadFile(ctx, url, destPath); err != nil {
			lastErr = err
			continue
		}

		b.logger.Debug("[PREFETCH] Downloaded package",
			"package", pkg.Name,
			"version", pkg.Version,
			"repo", repo)
		return nil
	}

	return lastErr
}

// downloadFile downloads url to destPath and returns the number of bytes. The
// transfer goes to a temporary file of its own beside destPath, so destPath
// exists only when it is complete, also when two builds fetch it at once.
func (b *PreFetchBuilder) downloadFile(ctx context.Context, url, destPath string) (int64, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, err
	}

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return 0, &MessageError{Msg: fmt.Sprintf("HTTP %d: %s", resp.StatusCode, url)}
	}

	var n int64
	if err := writeWholeFile(ctx, destPath, 0o644, func(out *os.File) (err error) {
		n, err = io.Copy(out, resp.Body)
		return err
	}); err != nil {
		return 0, err
	}
	return n, nil
}

// extractPackageMetadata extracts metadata from an APK file.
func (b *PreFetchBuilder) extractPackageMetadata(apkPath string) (*apkPackageEntry, error) {
	f, err := os.Open(apkPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	// Get file info for size
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}

	// Calculate checksum. Build-tagged: a FIPS build cannot compute the
	// APKINDEX Q1 (SHA-1) field and fails closed here.
	hasher, err := newAPKChecksumHasher()
	if err != nil {
		return nil, err
	}
	if _, err := io.Copy(hasher, f); err != nil {
		return nil, err
	}
	checksum := "Q1" + base64.StdEncoding.EncodeToString(hasher.Sum(nil))

	// Reset file position
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}

	// APK files are gzipped tar archives
	gzReader, err := gzip.NewReader(f)
	if err != nil {
		return nil, err
	}
	defer gzReader.Close()

	tarReader := tar.NewReader(gzReader)
	entry := &apkPackageEntry{
		Size:     info.Size(),
		Checksum: checksum,
	}

	// Look for .PKGINFO file
	for {
		header, err := tarReader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}

		if header.Name == ".PKGINFO" {
			if err := b.parsePKGINFO(tarReader, entry); err != nil {
				return nil, err
			}
			break
		}
	}

	// If we couldn't parse PKGINFO, try to extract info from filename
	if entry.Name == "" {
		base := filepath.Base(apkPath)
		base = strings.TrimSuffix(base, ".apk")

		// Find last hyphen that's followed by a digit (version separator)
		lastIdx := -1
		for i := len(base) - 1; i >= 0; i-- {
			if base[i] == '-' && i+1 < len(base) && base[i+1] >= '0' && base[i+1] <= '9' {
				lastIdx = i
				break
			}
		}

		if lastIdx > 0 {
			entry.Name = base[:lastIdx]
			entry.Version = base[lastIdx+1:]
		} else {
			entry.Name = base
			entry.Version = "unknown"
		}
		entry.Architecture = b.config.Architecture
	}

	return entry, nil
}

// parsePKGINFO parses the .PKGINFO file content.
func (b *PreFetchBuilder) parsePKGINFO(r io.Reader, entry *apkPackageEntry) error {
	scanner := bufio.NewScanner(r)

	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "#") || line == "" {
			continue
		}

		parts := strings.SplitN(line, " = ", 2)
		if len(parts) != 2 {
			continue
		}

		key := parts[0]
		value := parts[1]

		switch key {
		case "pkgname":
			entry.Name = value
		case "pkgver":
			entry.Version = value
		case "arch":
			entry.Architecture = value
		case "depend":
			depName := stripVersionConstraint(value)
			if depName != "" && !strings.HasPrefix(depName, "!") {
				entry.Dependencies = append(entry.Dependencies, depName)
			}
		case "provides":
			provName := stripVersionConstraint(value)
			if provName != "" {
				entry.Provides = append(entry.Provides, provName)
			}
		}
	}

	return scanner.Err()
}
