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

package vtpm

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

// Standard TPM handle constants for generated keys.
const (
	// SRKHandle is the standard handle for the Storage Root Key.
	SRKHandle uint32 = 0x81000001
)

// ProfileAssigner assigns device identity metadata to a profile.
// This decouples the vTPM generator from the device package to avoid
// import cycles. Implementations bind the EK serial, MAC address and (when
// available) the PEM-encoded EK certificate to a device profile so it becomes
// discoverable via FindConfigForDevice and verifiable via EK-certificate
// binding. *device.ProfileService satisfies this interface.
type ProfileAssigner interface {
	AssignToDeviceWithEK(ctx context.Context, profileID uint64, ekSerial, mac, ekCertPEM string) error
}

// GeneratorService implements the Generator interface for vTPM instance generation.
// It wraps the VTPMService to provide a simplified API focused on generation
// and device profile association.
type GeneratorService struct {
	config          *VTPMConfig
	vtpmService     VTPMService
	logger          *logging.Logger
	profileAssigner ProfileAssigner
	// profileIndex names the bundle of a profile, for each tenant on its own.
	profileIndex map[tenantProfile]string
	// profileCreations holds the creation that runs for a profile, if any.
	profileCreations map[tenantProfile]*profileCreation
	// profileIndexMu guards profileIndex and profileCreations.
	profileIndexMu sync.RWMutex
}

// tenantProfile names a device profile in the calls of one tenant. Another
// tenant that names the same profile ID gets neither the bundle nor its ID.
type tenantProfile struct {
	tenantID  string
	profileID uint64
}

// profileCreation is one running creation of a profile's vTPM.
type profileCreation struct {
	// done is closed when the creation has ended.
	done chan struct{}
	// instance is the created vTPM, nil when the creation failed. It is set
	// before done is closed.
	instance *VTPMInstance
}

// Ensure GeneratorService implements Generator.
var _ Generator = (*GeneratorService)(nil)

// NewGenerator creates a new vTPM generator service.
func NewGenerator(config *VTPMConfig, vtpmService VTPMService, logger *logging.Logger) (*GeneratorService, error) {
	if config == nil {
		config = DefaultVTPMConfig()
	}

	config.ApplyDefaults()

	if err := config.Validate(); err != nil {
		return nil, err
	}

	if vtpmService == nil {
		return nil, ErrInvalidConfig{Field: "vtpmService", Reason: "cannot be nil"}
	}

	if logger == nil {
		logger = logging.DefaultLogger()
	}

	gen := &GeneratorService{
		config:           config,
		vtpmService:      vtpmService,
		logger:           logger,
		profileIndex:     make(map[tenantProfile]string),
		profileCreations: make(map[tenantProfile]*profileCreation),
	}

	// Load profile index from existing bundles
	if err := gen.loadProfileIndex(); err != nil {
		logger.Warn("Failed to load profile index", "error", err)
	}

	return gen, nil
}

// SetProfileAssigner sets the optional ProfileAssigner used to bind
// the EK serial number to the device profile after vTPM generation.
// If not set, profile assignment is skipped (backward compatible).
func (g *GeneratorService) SetProfileAssigner(assigner ProfileAssigner) {
	g.profileAssigner = assigner
}

// loadProfileIndex scans the existing bundles of every tenant and builds the profile-to-bundle index.
func (g *GeneratorService) loadProfileIndex() error {
	ctx := context.WithValue(context.Background(), allTenantsContextKey{}, true)
	bundles, err := g.vtpmService.ListBundles(ctx, nil)
	if err != nil {
		return err
	}

	g.profileIndexMu.Lock()
	defer g.profileIndexMu.Unlock()

	for _, bundle := range bundles {
		if bundle.Manifest != nil && bundle.Manifest.DeviceProfileID != 0 {
			g.profileIndex[tenantProfile{bundle.TenantID, bundle.Manifest.DeviceProfileID}] = bundle.ID
		}
	}

	return nil
}

// Generate creates a new vTPM instance with the specified options.
func (g *GeneratorService) Generate(ctx context.Context, opts *GenerateOptions) (*VTPMInstance, error) {
	return g.generateInternal(ctx, opts, 0)
}

// GenerateForProfile creates a vTPM instance associated with a device profile.
//
// One creation runs for a profile at a time. A call that comes while it runs
// waits for it and returns its vTPM; the wait ends with ctx. When the creation
// failed, a waiting call creates the vTPM itself. A profile that has a vTPM
// already is refused with ErrVTPMAlreadyExists. Both hold for the tenant ctx is
// bound to: the calls of another tenant are neither joined nor reported.
//
// A profile without an ID names no device profile. Every such call creates a
// vTPM of its own, which GetByProfile does not find.
func (g *GeneratorService) GenerateForProfile(ctx context.Context, profile *entities.DeviceProfile, opts *GenerateOptions) (*VTPMInstance, error) {
	if profile == nil {
		return nil, ErrInvalidConfig{Field: "profile", Reason: "cannot be nil"}
	}

	tenantID, err := creationTenant(ctx)
	if err != nil {
		return nil, err
	}
	if profile.ID == 0 {
		return g.createWithoutProfile(ctx, profile, opts)
	}
	key := tenantProfile{tenantID, profile.ID}

	for {
		creation, first, err := g.joinProfileCreation(key)
		if err != nil {
			return nil, err
		}
		if first {
			return g.runProfileCreation(ctx, creation, key, profile, opts)
		}

		select {
		case <-creation.done:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		if creation.instance != nil {
			shared := *creation.instance
			shared.DeviceProfile = profile
			return &shared, nil
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
}

// createWithoutProfile creates a vTPM for a machine that names no device
// profile. It enters no index and is assigned to no profile.
func (g *GeneratorService) createWithoutProfile(ctx context.Context, profile *entities.DeviceProfile, opts *GenerateOptions) (*VTPMInstance, error) {
	instance, err := g.generateInternal(ctx, opts, 0)
	if err != nil {
		return nil, err
	}
	instance.DeviceProfile = profile
	return instance, nil
}

// joinProfileCreation returns the creation that runs for the profile. When none
// runs it registers one, and first tells the caller to carry it out.
func (g *GeneratorService) joinProfileCreation(key tenantProfile) (creation *profileCreation, first bool, err error) {
	g.profileIndexMu.Lock()
	defer g.profileIndexMu.Unlock()

	if existingID, exists := g.profileIndex[key]; exists {
		return nil, false, ErrVTPMAlreadyExists{ID: existingID}
	}
	if running, exists := g.profileCreations[key]; exists {
		return running, false, nil
	}
	creation = &profileCreation{done: make(chan struct{})}
	g.profileCreations[key] = creation
	return creation, true, nil
}

// runProfileCreation carries out a registered creation. Its end, also by a
// panic, updates the profile index and releases the waiting calls.
func (g *GeneratorService) runProfileCreation(ctx context.Context, creation *profileCreation, key tenantProfile, profile *entities.DeviceProfile, opts *GenerateOptions) (*VTPMInstance, error) {
	defer func() {
		g.profileIndexMu.Lock()
		if creation.instance != nil {
			g.profileIndex[key] = creation.instance.ID
		}
		delete(g.profileCreations, key)
		g.profileIndexMu.Unlock()
		close(creation.done)
	}()

	instance, err := g.createForProfile(ctx, profile, opts)
	if err != nil {
		return nil, err
	}

	// The waiting calls copy their own value, because the caller may change
	// the instance it gets.
	shared := *instance
	creation.instance = &shared
	return instance, nil
}

// createForProfile creates the bundle and assigns its EK identity to the
// profile. The bundle is removed when the assignment fails.
func (g *GeneratorService) createForProfile(ctx context.Context, profile *entities.DeviceProfile, opts *GenerateOptions) (*VTPMInstance, error) {
	instance, err := g.generateInternal(ctx, opts, profile.ID)
	if err != nil {
		return nil, err
	}

	instance.DeviceProfileID = profile.ID
	instance.DeviceProfile = profile

	if err := g.assignProfile(ctx, instance, profile.ID); err != nil {
		if removeErr := g.removeUnassigned(ctx, instance.ID); removeErr != nil {
			return nil, errors.Join(err, removeErr)
		}
		return nil, err
	}
	return instance, nil
}

// assignProfile assigns the EK serial (and, when available, the PEM-encoded EK
// certificate) to the profile if a ProfileAssigner is configured. The EK
// certificate lets pre-enrollment config delivery bind the delivered config to
// this device's hardware EK; it is best-effort and left empty when it cannot be
// exported.
func (g *GeneratorService) assignProfile(ctx context.Context, instance *VTPMInstance, profileID uint64) error {
	if g.profileAssigner == nil {
		return nil
	}
	ekSerial := g.extractEKSerial(ctx, instance)
	if ekSerial == "" {
		return nil
	}

	ekCertPEM := g.extractEKCertPEM(ctx, instance)
	if err := g.profileAssigner.AssignToDeviceWithEK(ctx, profileID, ekSerial, "", ekCertPEM); err != nil {
		return ErrProfileAssignmentFailed{
			ProfileID: profileID,
			EKSerial:  ekSerial,
			Cause:     err,
		}
	}

	g.logger.Info("Assigned EK identity to device profile",
		"profileID", profileID,
		"ekSerial", ekSerial,
		"ekCertPrestaged", ekCertPEM != "",
		"bundleID", instance.ID)
	return nil
}

// removeUnassigned removes the bundle of a creation that failed. The removal
// goes on when the caller's context has ended, because that may be why the
// creation failed. A bundle that is already gone is removed.
func (g *GeneratorService) removeUnassigned(ctx context.Context, id string) error {
	err := g.vtpmService.DeleteBundle(context.WithoutCancel(ctx), id)
	var notFound ErrBundleNotFound
	if err == nil || errors.As(err, &notFound) {
		return nil
	}
	return &WrappedError{Msg: "vtpm: bundle " + id + " could not be removed after its profile assignment failed", Err: err}
}

// extractEKSerial extracts the EK certificate serial number from a vTPM instance.
// It checks the bundle manifest for the serial number stored during bundle creation.
func (g *GeneratorService) extractEKSerial(ctx context.Context, instance *VTPMInstance) string {
	bundle, err := g.vtpmService.GetBundle(ctx, instance.ID)
	if err != nil {
		g.logger.Warn("Failed to get bundle for EK serial extraction",
			"bundleID", instance.ID, "error", err)
		return ""
	}

	if bundle.Manifest != nil && bundle.Manifest.EKCertificate != nil {
		return bundle.Manifest.EKCertificate.SerialNumber
	}

	return ""
}

// extractEKCertPEM returns the PEM-encoded EK certificate for a vTPM instance.
// It is best-effort: any failure to export or encode the certificate yields an
// empty string so profile assignment still succeeds with EK serial / MAC alone.
func (g *GeneratorService) extractEKCertPEM(ctx context.Context, instance *VTPMInstance) string {
	cert, err := g.ExportEKCertificate(ctx, instance.ID)
	if err != nil || cert == nil {
		g.logger.Warn("Failed to export EK certificate for profile binding",
			"bundleID", instance.ID, "error", err)
		return ""
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}))
}

// generateInternal performs the actual vTPM generation.
func (g *GeneratorService) generateInternal(ctx context.Context, opts *GenerateOptions, profileID uint64) (*VTPMInstance, error) {
	if opts == nil {
		opts = &GenerateOptions{}
	}

	// Apply defaults
	ekAlgorithm := opts.EKAlgorithm
	if ekAlgorithm == "" {
		ekAlgorithm = g.config.EKAlgorithm
	}

	hostname := opts.Hostname
	if hostname == "" {
		hostname = "vtpm-instance"
	}

	g.logger.Info("Generating vTPM instance",
		"hostname", hostname,
		"algorithm", ekAlgorithm,
		"secureBoot", opts.SecureBootEnabled,
		"profileID", profileID)

	// Create bundle options
	bundleOpts := &CreateBundleOptions{
		Mode:              BundleModePreAssigned,
		Hostname:          hostname,
		EKAlgorithm:       ekAlgorithm,
		SecureBootEnabled: opts.SecureBootEnabled,
		Labels:            opts.Labels,
		DeviceProfileID:   profileID,
	}

	// Create the bundle using VTPMService
	bundle, err := g.vtpmService.CreateBundle(ctx, bundleOpts)
	if err != nil {
		return nil, ErrGenerationFailed{Reason: "failed to create bundle", Cause: err}
	}

	// Build VTPMInstance from bundle
	instance := g.bundleToInstance(bundle)

	g.logger.Info("vTPM instance generated successfully",
		"id", instance.ID,
		"ekFingerprint", instance.EKFingerprint,
		"storagePath", instance.StoragePath)

	return instance, nil
}

// bundleToInstance converts a Bundle to a VTPMInstance.
func (g *GeneratorService) bundleToInstance(bundle *Bundle) *VTPMInstance {
	instance := &VTPMInstance{
		ID:          bundle.ID,
		Version:     g.config.Version,
		StoragePath: bundle.Runtime.BundlePath,
		SRKHandle:   SRKHandle,
		SocketPath:  bundle.Runtime.SocketPath,
		NVRAMPath:   bundle.Runtime.NVRAMPath,
		CreatedAt:   bundle.CreatedAt,
		Running:     bundle.Runtime.Running,
		Binding:     bundle.binding(),
	}

	// Extract EK fingerprint from manifest
	if bundle.Manifest != nil {
		if bundle.Manifest.EKCertificate != nil {
			instance.EKFingerprint = bundle.Manifest.EKCertificate.Fingerprint
		}
		if bundle.Manifest.DeviceProfileID != 0 {
			instance.DeviceProfileID = bundle.Manifest.DeviceProfileID
		}
	}

	return instance
}

// Get retrieves a vTPM instance by ID.
func (g *GeneratorService) Get(ctx context.Context, id string) (*VTPMInstance, error) {
	bundle, err := g.vtpmService.GetBundle(ctx, id)
	if err != nil {
		// Check if it's a bundle not found error
		if _, ok := err.(ErrBundleNotFound); ok {
			return nil, ErrVTPMNotFound{ID: id}
		}
		return nil, err
	}

	return g.bundleToInstance(bundle), nil
}

// GetByProfile retrieves the vTPM instance associated with a device profile.
func (g *GeneratorService) GetByProfile(ctx context.Context, profileID uint64) (*VTPMInstance, error) {
	tenantID, err := creationTenant(ctx)
	if err != nil {
		return nil, err
	}

	g.profileIndexMu.RLock()
	bundleID, exists := g.profileIndex[tenantProfile{tenantID, profileID}]
	g.profileIndexMu.RUnlock()

	if !exists {
		return nil, ErrProfileNotAssociated{ProfileID: profileID}
	}

	return g.Get(ctx, bundleID)
}

// Delete removes a vTPM instance and all its state files.
func (g *GeneratorService) Delete(ctx context.Context, id string) error {
	// Get the bundle first to check for profile association
	bundle, err := g.vtpmService.GetBundle(ctx, id)
	if err != nil {
		if _, ok := err.(ErrBundleNotFound); ok {
			return ErrVTPMNotFound{ID: id}
		}
		return err
	}

	// Delete the bundle
	if err := g.vtpmService.DeleteBundle(ctx, id); err != nil {
		return err
	}

	// The profile is free once its bundle is gone.
	if bundle.Manifest != nil && bundle.Manifest.DeviceProfileID != 0 {
		profile := tenantProfile{bundle.TenantID, bundle.Manifest.DeviceProfileID}
		g.profileIndexMu.Lock()
		if g.profileIndex[profile] == id {
			delete(g.profileIndex, profile)
		}
		g.profileIndexMu.Unlock()
	}

	g.logger.Info("vTPM instance deleted", "id", id)
	return nil
}

// List returns all vTPM instances.
func (g *GeneratorService) List(ctx context.Context) ([]*VTPMInstance, error) {
	bundles, err := g.vtpmService.ListBundles(ctx, nil)
	if err != nil {
		return nil, err
	}

	instances := make([]*VTPMInstance, 0, len(bundles))
	for _, bundle := range bundles {
		instances = append(instances, g.bundleToInstance(bundle))
	}

	return instances, nil
}

// Start starts the swtpm daemon for the vTPM instance.
func (g *GeneratorService) Start(ctx context.Context, id string) error {
	if _, err := g.vtpmService.Start(ctx, id); err != nil {
		return err
	}
	g.logger.Info("vTPM instance started", "id", id)
	return nil
}

// Stop stops the swtpm daemon for the vTPM instance.
func (g *GeneratorService) Stop(ctx context.Context, id string) error {
	if _, err := g.vtpmService.Stop(ctx, id); err != nil {
		return err
	}
	g.logger.Info("vTPM instance stopped", "id", id)
	return nil
}

// IsRunning checks if the vTPM instance is running.
func (g *GeneratorService) IsRunning(id string) bool {
	return g.vtpmService.IsRunning(id)
}

// ExportEKCertificate exports the EK certificate for the vTPM instance.
func (g *GeneratorService) ExportEKCertificate(ctx context.Context, id string) (*x509.Certificate, error) {
	// The certificate is read from disk or from the TPM after the checks, so
	// the bundle stays in place until then.
	_, release, err := g.vtpmService.HoldBundle(ctx, id)
	if err != nil {
		if _, ok := err.(ErrBundleNotFound); ok {
			return nil, ErrVTPMNotFound{ID: id}
		}
		return nil, err
	}
	defer release()
	bundle, err := g.vtpmService.GetBundle(ctx, id)
	if err != nil {
		return nil, err
	}

	// Read the EK certificate from the bundle
	ekCertPath := filepath.Join(bundle.Runtime.BundlePath, "tpm", "ek.crt")

	certPEM, err := os.ReadFile(ekCertPath)
	if err != nil {
		// If no separate cert file, try to read from NV RAM when running
		if bundle.Runtime.Running {
			return g.readEKCertFromRunningTPM(ctx, bundle)
		}
		return nil, ErrEKGenerationFailed{Cause: err}
	}

	cert, err := x509.ParseCertificate(certPEM)
	if err != nil {
		// Try PEM decoding first
		return nil, ErrEKGenerationFailed{Cause: err}
	}

	return cert, nil
}

// readEKCertFromRunningTPM reads the EK certificate from a running vTPM's NV RAM.
func (g *GeneratorService) readEKCertFromRunningTPM(ctx context.Context, bundle *Bundle) (*x509.Certificate, error) {
	// Determine algorithm from manifest
	algorithm := EKAlgorithmRSA
	if bundle.Manifest != nil && bundle.Manifest.EKAlgorithm != "" {
		algorithm = bundle.Manifest.EKAlgorithm
	}

	// Use EKCertInjector to read the certificate
	injector := NewEKCertInjector(bundle.Runtime.SocketPath, g.logger)
	cert, err := injector.ReadCertificate(ctx, algorithm)
	if err != nil {
		return nil, ErrEKGenerationFailed{Cause: err}
	}

	return cert, nil
}

// GetEKFingerprint returns the EK certificate fingerprint.
func (g *GeneratorService) GetEKFingerprint(ctx context.Context, id string) (string, error) {
	bundle, err := g.vtpmService.GetBundle(ctx, id)
	if err != nil {
		if _, ok := err.(ErrBundleNotFound); ok {
			return "", ErrVTPMNotFound{ID: id}
		}
		return "", err
	}

	if bundle.Manifest != nil && bundle.Manifest.EKCertificate != nil {
		return bundle.Manifest.EKCertificate.Fingerprint, nil
	}

	// If fingerprint not in manifest, try to compute it from the certificate
	cert, err := g.ExportEKCertificate(ctx, id)
	if err != nil {
		return "", err
	}

	return certFingerprint(cert), nil
}

// CallerTenant returns the tenant ctx is bound to.
func (g *GeneratorService) CallerTenant(ctx context.Context) (string, error) {
	return creationTenant(ctx)
}

// HoldBinding keeps the bundle binding names in place until the returned
// function is called.
func (g *GeneratorService) HoldBinding(ctx context.Context, binding BundleBinding) (func(), error) {
	held, release, err := g.vtpmService.HoldBundle(ContextWithTenant(ctx, binding.TenantID), binding.BundleID)
	if err != nil {
		var notFound ErrBundleNotFound
		if errors.As(err, &notFound) {
			return nil, ErrVTPMNotFound{ID: binding.BundleID}
		}
		return nil, err
	}
	if held.Binding != binding {
		release()
		return nil, ErrBundleReplaced{ID: binding.BundleID}
	}
	return release, nil
}

// Close releases resources held by the generator.
func (g *GeneratorService) Close() error {
	return g.vtpmService.Close()
}

// InstanceMetadata contains serializable metadata for a vTPM instance.
type InstanceMetadata struct {
	ID              string            `json:"id"`
	Version         TPMVersion        `json:"version"`
	EKFingerprint   string            `json:"ek_fingerprint"`
	SRKHandle       uint32            `json:"srk_handle"`
	DeviceProfileID uint64            `json:"device_profile_id,omitempty"`
	Labels          map[string]string `json:"labels,omitempty"`
	CreatedAt       time.Time         `json:"created_at"`
}

// SaveMetadata saves instance metadata to a JSON file.
func (g *GeneratorService) SaveMetadata(instance *VTPMInstance) error {
	metadata := &InstanceMetadata{
		ID:              instance.ID,
		Version:         instance.Version,
		EKFingerprint:   instance.EKFingerprint,
		SRKHandle:       instance.SRKHandle,
		DeviceProfileID: instance.DeviceProfileID,
		CreatedAt:       instance.CreatedAt,
	}

	metadataPath := filepath.Join(instance.StoragePath, "instance.json")
	data, err := json.MarshalIndent(metadata, "", "  ")
	if err != nil {
		return ErrGenerationFailed{Reason: "failed to marshal metadata", Cause: err}
	}

	if err := os.WriteFile(metadataPath, data, 0600); err != nil {
		return ErrGenerationFailed{Reason: "failed to write metadata", Cause: err}
	}

	return nil
}

// LoadMetadata loads instance metadata from a JSON file.
func (g *GeneratorService) LoadMetadata(id string) (*InstanceMetadata, error) {
	bundlePath := g.vtpmService.GetBundlePath(id)
	metadataPath := filepath.Join(bundlePath, "instance.json")

	data, err := os.ReadFile(metadataPath)
	if err != nil {
		return nil, ErrVTPMNotFound{ID: id}
	}

	var metadata InstanceMetadata
	if err := json.Unmarshal(data, &metadata); err != nil {
		return nil, ErrInvalidManifest{Reason: "failed to parse instance metadata"}
	}

	return &metadata, nil
}
