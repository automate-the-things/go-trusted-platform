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
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v2"

	"github.com/jeremyhahn/go-trusted-platform/pkg/authenticode"
	"github.com/jeremyhahn/go-trusted-platform/pkg/installer"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/secureboot"
)

// SecureBootCertDirName is the directory under the build's work directory
// that holds the resolved PK, KEK and DB certificates.
const SecureBootCertDirName = "secure-boot-certs"

// KMSClients are the operator's platform clients a build reaches kms://
// Secure Boot references through: platform.Client's KMS() and CA().
type KMSClients struct {
	KMS secureboot.KMSSignClient
	CA  secureboot.CertificateGetter
}

// KMSClientsFunc opens the operator's platform clients. A build calls it only
// when the platform config names a kms:// reference, so a build that signs
// with file keys never connects.
type KMSClientsFunc func() (*KMSClients, error)

// SecureBootMaterial is what a build preseeds and signs with.
type SecureBootMaterial struct {
	// CertDir holds PK.crt, KEK.crt and DB.crt (PEM), and INSTALL-DB.crt when
	// the build has the installer's certificate: the certificates the U-Boot
	// preseed and the media's enrollment set are built from.
	CertDir string
	// DB signs build artifacts (kernels, iPXE) with the Secure Boot DB key:
	// the KMS-held key for a kms:// reference, the file pair otherwise.
	DB authenticode.Authenticode
	// DBKey and DBCert are the same DB key and its certificate, for signing
	// what is not a PE image: the diskless root manifest, which the
	// installer verifies against the DB certificate on its media.
	DBKey  crypto.Signer
	DBCert *x509.Certificate
	// installer signs the images that install a machine. It is nil, and
	// installerErr says why, on a build host without the installer's key.
	installer    authenticode.Authenticode
	installerErr error
}

// ResolveSecureBootMaterial resolves the build's Secure Boot certificates and
// DB signer from the platform config's secure-boot section, whatever holds the
// keys: a kms:// reference is fetched through the operator's platform client
// (the private key never leaves the KMS), a media file:// reference or no
// reference is read from build.KeysDir. It returns nil when Secure Boot is off.
func ResolveSecureBootMaterial(ctx context.Context, build *ISOBuildConfig, clients KMSClientsFunc, logger *logging.Logger) (*SecureBootMaterial, error) {
	if !build.SecureBoot {
		return nil, nil
	}
	sb, err := platformSecureBoot(build.PlatformConfigFile)
	if err != nil {
		return nil, err
	}
	if err := validateInstallerReferences(sb); err != nil {
		return nil, err
	}
	r := &materialResolver{keysDir: build.KeysDir, sb: sb, clientsFunc: clients}

	certDir := filepath.Join(build.WorkDir, SecureBootCertDirName)
	if err := os.RemoveAll(certDir); err != nil {
		return nil, &SecureBootMaterialError{Step: "clearing " + certDir, Err: err}
	}
	if err := os.MkdirAll(certDir, 0o755); err != nil {
		return nil, &SecureBootMaterialError{Step: "creating " + certDir, Err: err}
	}
	for _, role := range []struct {
		name string
		ref  installer.SecureBootKeyRef
	}{{"PK", sb.PK}, {"KEK", sb.KEK}, {"DB", sb.DB}} {
		cert, err := r.certificate(ctx, role.name, role.ref)
		if err != nil {
			return nil, err
		}
		out := filepath.Join(certDir, role.name+".crt")
		if err := os.WriteFile(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}), 0o644); err != nil {
			return nil, &SecureBootMaterialError{Step: "writing " + out, Err: err}
		}
	}

	run, err := r.dbPair(ctx)
	if err != nil {
		return nil, err
	}
	db, err := run.authenticode(ctx, "DB signer", logger)
	if err != nil {
		return nil, err
	}
	material := &SecureBootMaterial{CertDir: certDir, DB: db, DBKey: run.key, DBCert: run.cert}
	if err := r.addInstaller(ctx, material, logger); err != nil {
		return nil, err
	}
	return material, nil
}

// validateInstallerReferences holds secure-boot.install-db to the rules of the
// platform config before anything is resolved, so no KMS is asked for a
// certificate the config does not name. The build turned Secure Boot on, so the
// section is checked whatever its own enabled says. A build whose config names
// no DB key takes it from the keys directory.
func validateInstallerReferences(sb *installer.SecureBootConfig) error {
	refs := installer.SecureBootConfig{Enabled: true, DB: trimmedRef(sb.DB), InstallDB: trimmedRef(sb.InstallDB)}
	if refs.InstallDB.KeyURI == "" && refs.InstallDB.CertURI == "" {
		return nil
	}
	if refs.DB.KeyURI == "" {
		refs.DB.KeyURI = "file://" + SecureBootKeysMediaDir + "/DB.key"
	}
	if err := refs.Validate(); err != nil {
		return &SecureBootMaterialError{Step: "the platform config", Err: err}
	}
	return nil
}

// trimmedRef returns the key reference without the space around its URIs, which
// the resolver ignores.
func trimmedRef(ref installer.SecureBootKeyRef) installer.SecureBootKeyRef {
	return installer.SecureBootKeyRef{KeyURI: strings.TrimSpace(ref.KeyURI), CertURI: strings.TrimSpace(ref.CertURI)}
}

// addInstaller adds the installer's certificate and signer to the material. A
// build host without the installer's key keeps the refusal for SignerFor: only
// a build that signs an installer needs the key.
func (r *materialResolver) addInstaller(ctx context.Context, material *SecureBootMaterial, logger *logging.Logger) error {
	cert, err := r.installerCertificate(ctx)
	if err != nil {
		return err
	}
	if cert != nil {
		if err := refuseOneKey(material.DBCert, cert); err != nil {
			return err
		}
		out := filepath.Join(material.CertDir, installer.SecureBootInstallCertFile)
		if err := os.WriteFile(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}), 0o644); err != nil {
			return &SecureBootMaterialError{Step: "writing " + out, Err: err}
		}
	}
	pair, err := r.installerPair(ctx)
	var missing *InstallerKeyMissingError
	if errors.As(err, &missing) {
		material.installerErr = missing
		return nil
	}
	if err != nil {
		return err
	}
	if err := refuseOneKey(material.DBCert, pair.cert); err != nil {
		return err
	}
	material.installer, err = pair.authenticode(ctx, "installer signer", logger)
	return err
}

// SecureBootUse is what an image is for. It decides which key signs it.
type SecureBootUse string

const (
	// SecureBootUseRun is an image a machine runs: its own boot image, the
	// image a diskless machine boots, iPXE and U-Boot.
	SecureBootUseRun SecureBootUse = "run"
	// SecureBootUseInstall is an image that installs a machine: the boot
	// image of the installer's medium.
	SecureBootUseInstall SecureBootUse = "install"
)

// SignerFor returns the signer of the images of a use. A build that has no key
// for the installer is refused with an InstallerKeyMissingError; the key of the
// images that run is never used in its place.
func (m *SecureBootMaterial) SignerFor(use SecureBootUse) (authenticode.Authenticode, error) {
	switch use {
	case SecureBootUseRun:
		return m.DB, nil
	case SecureBootUseInstall:
		if m.installerErr != nil {
			return nil, m.installerErr
		}
		return m.installer, nil
	default:
		return nil, &UnknownSecureBootUseError{Use: use}
	}
}

// materialResolver resolves one build's references, opening the platform
// clients at most once.
type materialResolver struct {
	keysDir     string
	sb          *installer.SecureBootConfig
	clientsFunc KMSClientsFunc
	clients     *KMSClients
}

// kms returns the operator's platform clients, opening them on first use.
func (r *materialResolver) kms() (*KMSClients, error) {
	if r.clients != nil {
		return r.clients, nil
	}
	if r.clientsFunc == nil {
		return nil, &SecureBootMaterialError{Step: "reaching the KMS", Err: &MessageError{Msg: "the platform config names a kms:// Secure Boot key, and no platform client is configured"}}
	}
	clients, err := r.clientsFunc()
	if err != nil {
		return nil, &SecureBootMaterialError{Step: "connecting to the platform", Err: err}
	}
	r.clients = clients
	return clients, nil
}

// certificate resolves one role's certificate: from the KMS for a kms://
// reference (cert-uri, else the key's id), otherwise from the keys directory
// (the media file a file:// reference names, else <ROLE>.crt).
func (r *materialResolver) certificate(ctx context.Context, role string, ref installer.SecureBootKeyRef) (*x509.Certificate, error) {
	if isKMSRef(ref.CertURI) || (ref.CertURI == "" && isKMSRef(ref.KeyURI)) {
		clients, err := r.kms()
		if err != nil {
			return nil, err
		}
		certRef := secureboot.KMSKeyID(ref.CertURI)
		if certRef == "" {
			certRef = secureboot.KMSKeyID(ref.KeyURI)
		}
		cert, err := secureboot.FetchKMSCertificate(ctx, clients.CA, certRef)
		if err != nil {
			return nil, &SecureBootMaterialError{Step: role + " certificate", Err: err}
		}
		return cert, nil
	}
	name := role + ".crt"
	if file, ok := secureBootMediaFileName(ref.CertURI); ok {
		name = file
	}
	cert, err := authenticode.LoadCertificate(filepath.Join(r.keysDir, name))
	if err != nil {
		return nil, &SecureBootMaterialError{Step: role + " certificate", Err: err}
	}
	return cert, nil
}

// signingPair is one Secure Boot key with its certificate.
type signingPair struct {
	key  crypto.Signer
	cert *x509.Certificate
}

// authenticode returns the signer of PE images the pair makes.
func (p *signingPair) authenticode(ctx context.Context, step string, logger *logging.Logger) (authenticode.Authenticode, error) {
	signer, err := authenticode.NewCryptoSigner(ctx, p.key, p.cert, logger)
	if err != nil {
		return nil, &SecureBootMaterialError{Step: step, Err: err}
	}
	return signer, nil
}

// pair loads a signing pair: the KMS-held key for a kms:// key-uri, the files
// at keyPath and certPath otherwise.
func (r *materialResolver) pair(ctx context.Context, step string, ref installer.SecureBootKeyRef, keyPath, certPath string) (*signingPair, error) {
	var (
		p   signingPair
		err error
	)
	if isKMSRef(ref.KeyURI) {
		clients, kmsErr := r.kms()
		if kmsErr != nil {
			return nil, kmsErr
		}
		p.key, p.cert, err = secureboot.NewKMSSigner(ctx, clients.KMS, clients.CA, ref.KeyURI, ref.CertURI)
	} else {
		p.key, p.cert, err = authenticode.LoadSigningPair(keyPath, certPath)
	}
	if err != nil {
		return nil, &SecureBootMaterialError{Step: step, Err: err}
	}
	return &p, nil
}

// dbPair loads the key of the images that run: the KMS-held key for a kms://
// key-uri, the keys directory's pair (the media files a file:// reference
// names, else DB.key / DB.crt) otherwise.
func (r *materialResolver) dbPair(ctx context.Context) (*signingPair, error) {
	keyName, certName := "DB.key", "DB.crt"
	if file, ok := secureBootMediaFileName(r.sb.DB.KeyURI); ok {
		keyName = file
	}
	if file, ok := secureBootMediaFileName(r.sb.DB.CertURI); ok {
		certName = file
	}
	return r.pair(ctx, "DB signer", r.sb.DB, filepath.Join(r.keysDir, keyName), filepath.Join(r.keysDir, certName))
}

// installerFile returns the build host's path of a file reference of the
// installer's pair: a media reference is that file of the keys directory, any
// other file:// path is itself, and no reference is def.
func (r *materialResolver) installerFile(uri, def string) (string, error) {
	uri = strings.TrimSpace(uri)
	if uri == "" {
		return def, nil
	}
	if name, ok := secureBootMediaFileName(uri); ok {
		return filepath.Join(r.keysDir, name), nil
	}
	if path := uri[min(len("file://"), len(uri)):]; hasFoldPrefix(uri, "file://") && filepath.IsAbs(path) {
		return filepath.Clean(path), nil
	}
	return "", &SecureBootMaterialError{Step: "installer signer", Err: &MessageError{Msg: "not a kms:// or file:// reference: " + uri}}
}

// installerPaths returns the build host's paths of the installer's key and
// certificate files. A certificate the reference does not name lies beside
// the key.
func (r *materialResolver) installerPaths() (keyPath, certPath string, err error) {
	keyPath = filepath.Join(r.keysDir, installer.SecureBootInstallKeyFile)
	if !isKMSRef(r.sb.InstallDB.KeyURI) {
		if keyPath, err = r.installerFile(r.sb.InstallDB.KeyURI, keyPath); err != nil {
			return "", "", err
		}
	}
	certPath, err = r.installerFile(r.sb.InstallDB.CertURI, filepath.Join(filepath.Dir(keyPath), installer.SecureBootInstallCertFile))
	return keyPath, certPath, err
}

// installerPair loads the key that signs the installer, by secure-boot.install-db
// or by the names it has in the keys directory. A build host that does not have
// the key gets an InstallerKeyMissingError.
func (r *materialResolver) installerPair(ctx context.Context) (*signingPair, error) {
	const step = "installer signer"
	if isKMSRef(r.sb.InstallDB.KeyURI) {
		return r.pair(ctx, step, r.sb.InstallDB, "", "")
	}
	keyPath, certPath, err := r.installerPaths()
	if err != nil {
		return nil, err
	}
	for _, path := range []string{keyPath, certPath} {
		if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
			return nil, &InstallerKeyMissingError{Path: path}
		}
	}
	return r.pair(ctx, step, r.sb.InstallDB, keyPath, certPath)
}

// installerCertificate loads the certificate of the installer, and nil when
// this build has none.
func (r *materialResolver) installerCertificate(ctx context.Context) (*x509.Certificate, error) {
	ref := r.sb.InstallDB
	if isKMSRef(ref.CertURI) || (ref.CertURI == "" && isKMSRef(ref.KeyURI)) {
		return r.certificate(ctx, "INSTALL-DB", ref)
	}
	_, certPath, err := r.installerPaths()
	if err != nil {
		return nil, err
	}
	cert, err := authenticode.LoadCertificate(certPath)
	if errors.Is(err, os.ErrNotExist) && ref == (installer.SecureBootKeyRef{}) {
		return nil, nil
	}
	if err != nil {
		return nil, &SecureBootMaterialError{Step: "INSTALL-DB certificate", Err: err}
	}
	return cert, nil
}

// refuseOneKey refuses an installer certificate that holds the key of the
// images that run.
func refuseOneKey(run, install *x509.Certificate) error {
	if bytes.Equal(run.RawSubjectPublicKeyInfo, install.RawSubjectPublicKeyInfo) {
		return &OneKeyForBothUsesError{}
	}
	return nil
}

// platformSecureBoot decodes the platform config's secure-boot section into the
// platform's one SecureBootConfig definition. A build with no platform config,
// or a config with no section, has no references: every role then comes from
// the keys directory.
func platformSecureBoot(configPath string) (*installer.SecureBootConfig, error) {
	if configPath == "" {
		return &installer.SecureBootConfig{}, nil
	}
	data, err := os.ReadFile(configPath)
	if err != nil {
		return nil, &SecureBootMaterialError{Step: "reading " + configPath, Err: err}
	}
	var wrapper struct {
		SecureBoot *installer.SecureBootConfig `yaml:"secure-boot"`
	}
	if err := yaml.Unmarshal(data, &wrapper); err != nil {
		return nil, &SecureBootMaterialError{Step: "parsing " + configPath, Err: err}
	}
	if wrapper.SecureBoot == nil {
		return &installer.SecureBootConfig{}, nil
	}
	return wrapper.SecureBoot, nil
}

// isKMSRef reports whether ref is a kms:// reference (case-insensitive).
func isKMSRef(ref string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(ref)), "kms://")
}

// SecureBootMaterialError is a build's Secure Boot certificates or DB signer
// that could not be resolved.
type SecureBootMaterialError struct {
	Step string
	Err  error
}

func (e *SecureBootMaterialError) Error() string {
	return "iso: secure boot material: " + e.Step + ": " + e.Err.Error()
}

func (e *SecureBootMaterialError) Unwrap() error { return e.Err }

// InstallMedia is a staged install-media tree and the Secure Boot material it
// was staged with.
type InstallMedia struct {
	// WorkDir is the build's work directory; Dir the staged tree in it.
	WorkDir string
	Dir     string
	// SecureBoot is the build's resolved certificates and DB signer; nil
	// when Secure Boot is off.
	SecureBoot *SecureBootMaterial
	// customizer staged the tree, with the media's configuration.
	customizer *Customizer
}

// InstallerInitramfs rewrites a netboot release's initramfs at path as this
// media's installer initramfs (Customizer.InstallerInitramfs): booted over
// the network with the media as its payload, it runs this media's autoinstall.
func (m *InstallMedia) InstallerInitramfs(ctx context.Context, path string) error {
	return m.customizer.InstallerInitramfs(ctx, path)
}

// StageInstallMedia stages the installer's media tree — the platform binaries,
// the baked platform config with the given installer overrides, the pre-fetched
// packages, the dracut module and the Secure Boot material — into dirName under
// the build's work directory. It is the part every install medium shares: the
// ISO, the factory image, and each netboot media set. The build's architecture
// must already be set.
func StageInstallMedia(ctx context.Context, build *ISOBuildConfig, dirName string, overrides InstallerOverrides, clients KMSClientsFunc, logger *logging.Logger) (*InstallMedia, error) {
	if err := build.Validate(); err != nil {
		return nil, &StageMediaError{Step: "validating the build configuration", Err: err}
	}
	if err := build.ResolveBinaries(); err != nil {
		return nil, &StageMediaError{Step: "resolving the target binaries", Err: err}
	}
	workDir, err := build.ResolveWorkDir()
	if err != nil {
		return nil, &StageMediaError{Step: "resolving the work directory", Err: err}
	}
	decision, err := EnsureSecureBootKeys(ctx, logger, build)
	if err != nil {
		return nil, &StageMediaError{Step: "Secure Boot keys", Err: err}
	}
	logger.Info("[MEDIA] Secure Boot keys", "decision", string(decision), "dir", build.KeysDir)
	material, err := ResolveSecureBootMaterial(ctx, build, clients, logger)
	if err != nil {
		return nil, &StageMediaError{Step: "Secure Boot material", Err: err}
	}

	mediaDir := filepath.Join(workDir, dirName)
	platformCfg := NewPlatformISOConfig(build, workDir)
	platformCfg.Directories.ISO = mediaDir
	platformCfg.Installer = overrides
	platformCfg.Installer.PlatformAPKDir = build.PlatformAPKDir
	if err := platformCfg.Validate(); err != nil {
		return nil, &StageMediaError{Step: "validating the media configuration", Err: err}
	}
	customizer := NewCustomizer(platformCfg, logger)
	customizer.kmsClients = clients
	if err := customizer.StageMedia(ctx); err != nil {
		return nil, &StageMediaError{Step: "staging the install media", Err: err}
	}
	return &InstallMedia{WorkDir: workDir, Dir: mediaDir, SecureBoot: material, customizer: customizer}, nil
}

// StageMediaError is a step of staging install media that failed.
type StageMediaError struct {
	Step string
	Err  error
}

func (e *StageMediaError) Error() string { return "iso: " + e.Step + ": " + e.Err.Error() }
func (e *StageMediaError) Unwrap() error { return e.Err }
