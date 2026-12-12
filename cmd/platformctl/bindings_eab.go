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

package main

import (
	"encoding/base64"
	"errors"
	"log/slog"
	"strconv"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// EABBinding exposes the EAB (ACME External Account Binding) credential
// operations to the desktop frontend (#2050).
type EABBinding struct {
	logger *slog.Logger
	conn   *ConnectionBinding
}

// NewEABBinding creates an EAB binding that shares conn.
func NewEABBinding(logger *slog.Logger, conn *ConnectionBinding) *EABBinding {
	return &EABBinding{logger: logger, conn: conn}
}

// EABCapability says whether the desktop view enables one EAB operation and,
// when it does not, why. Enabled follows whether the connection and its EAB
// client exist; the desktop has no capabilities client, so the server's
// per-operation answer (not-configured, blocked) is not read here and a
// server-side refusal appears when the call is made. Op carries the
// operation names the web page's capability gate uses.
type EABCapability struct {
	Op      string `json:"op"`
	Enabled bool   `json:"enabled"`
	Reason  string `json:"reason,omitempty"`
}

// eabOps are the EAB operations the desktop view offers, by capability name.
var eabOps = []string{
	"GET /api/v1/eab/credentials",
	"POST /api/v1/eab/credentials",
	"GET /api/v1/eab/credentials/{id:[0-9]+}",
	"POST /api/v1/eab/credentials/{id:[0-9]+}/revoke",
	"DELETE /api/v1/eab/credentials/{id:[0-9]+}",
	"GET /api/v1/eab/credentials/key/{key}",
	"POST /api/v1/eab/credentials/validate",
	"GET /api/v1/eab/credentials/{id:[0-9]+}/qrcode",
	"GET /api/v1/eab/credentials/{id:[0-9]+}/url",
	"POST /api/v1/eab/credentials/{id:[0-9]+}/used",
	"POST /api/v1/eab/credentials/cleanup",
}

// Capabilities reports, per EAB operation, the connection-level gate: every
// operation is enabled when the connection and its EAB client exist, and
// refused with that error (no connection, or no EAB service on it) when
// they do not. The desktop has no capabilities client, so the server's
// per-operation answer (not-configured, blocked) is not read here; a
// server-side refusal appears when the call is made.
func (b *EABBinding) Capabilities() []EABCapability {
	_, err := b.eabClient()
	caps := make([]EABCapability, 0, len(eabOps))
	for _, op := range eabOps {
		c := EABCapability{Op: op, Enabled: err == nil}
		if err != nil {
			c.Reason = err.Error()
		}
		caps = append(caps, c)
	}
	return caps
}

// eabClient returns the connection's EAB service client, or an error when
// there is no connection or the connection does not serve EAB.
func (b *EABBinding) eabClient() (platformv1.EABServiceClient, error) {
	cl, err := b.conn.loadClient()
	if err != nil {
		return nil, err
	}
	eab := (*cl).EAB()
	if eab == nil {
		return nil, &ServiceUnavailableError{Service: "EAB"}
	}
	return eab, nil
}

// ListCredentials lists the tenant's EAB credentials, only the active ones
// when activeOnly is set. HMAC keys are never included.
func (b *EABBinding) ListCredentials(tenantID string, activeOnly bool) (*platformv1.ListEABCredentialsResponse, error) {
	eab, err := b.eabClient()
	if err != nil {
		return nil, err
	}
	return eab.ListCredentials(b.conn.ctx, &platformv1.ListEABCredentialsRequest{
		TenantId:   tenantID,
		ActiveOnly: activeOnly,
	})
}

// GetCredential returns the EAB credential with the given ID.
func (b *EABBinding) GetCredential(id uint64) (*platformv1.EABCredential, error) {
	eab, err := b.eabClient()
	if err != nil {
		return nil, err
	}
	resp, err := eab.GetCredential(b.conn.ctx, &platformv1.GetEABCredentialRequest{CredentialId: id})
	if err != nil {
		return nil, err
	}
	if resp.GetCredential() == nil {
		return nil, &NoCredentialReturnedError{ID: id}
	}
	return resp.GetCredential(), nil
}

// GetCredentialByKeyID returns the EAB credential whose ACME key ID is keyID.
// An empty keyID is refused before the request is sent.
func (b *EABBinding) GetCredentialByKeyID(keyID string) (*platformv1.EABCredential, error) {
	if keyID == "" {
		return nil, ErrEABKeyIDRequired
	}
	eab, err := b.eabClient()
	if err != nil {
		return nil, err
	}
	resp, err := eab.GetCredentialByKeyID(b.conn.ctx, &platformv1.GetEABCredentialByKeyIDRequest{KeyId: keyID})
	if err != nil {
		return nil, err
	}
	if resp.GetCredential() == nil {
		return nil, &NoCredentialForKeyError{KeyID: keyID}
	}
	return resp.GetCredential(), nil
}

// GetEnrollmentURL returns the enrollment URL of the EAB credential with
// the given ID. path, when set, is the enrollment path the server joins to
// its base URL; empty means the server's default.
func (b *EABBinding) GetEnrollmentURL(id uint64, path string) (string, error) {
	eab, err := b.eabClient()
	if err != nil {
		return "", err
	}
	resp, err := eab.GetEnrollmentURL(b.conn.ctx, &platformv1.GetEABEnrollmentURLRequest{
		CredentialId: id,
		Path:         path,
	})
	if err != nil {
		return "", err
	}
	if resp.GetUrl() == "" {
		return "", &NoEnrollmentURLError{ID: id}
	}
	return resp.GetUrl(), nil
}

// MarkCredentialUsed records that credential id has been consumed by an
// ACME account binding, so the server refuses it for any later one.
func (b *EABBinding) MarkCredentialUsed(id uint64) error {
	eab, err := b.eabClient()
	if err != nil {
		return err
	}
	resp, err := eab.MarkCredentialUsed(b.conn.ctx, &platformv1.MarkEABCredentialUsedRequest{
		CredentialId: id,
	})
	if err != nil {
		return err
	}
	if status := resp.GetStatus(); status != nil && !status.GetSuccess() {
		return &EABStatusError{ID: id, Message: status.GetMessage()}
	}
	return nil
}

// RevokeCredential revokes the credential id on behalf of revokerID; a
// response whose status reports failure comes back as an EABStatusError.
func (b *EABBinding) RevokeCredential(id, revokerID uint64) error {
	eab, err := b.eabClient()
	if err != nil {
		return err
	}
	resp, err := eab.RevokeCredential(b.conn.ctx, &platformv1.RevokeEABCredentialRequest{
		CredentialId: id,
		RevokerId:    revokerID,
	})
	if err != nil {
		return err
	}
	if status := resp.GetStatus(); status != nil && !status.GetSuccess() {
		return &EABStatusError{ID: id, Message: status.GetMessage()}
	}
	return nil
}

// ValidateCredential asks the server whether keyID and its HMAC key form a
// valid EAB credential. An invalid pair is not an error: the response says
// Valid false and carries the server's reason in ErrorMessage.
func (b *EABBinding) ValidateCredential(keyID, hmacKey string) (*platformv1.ValidateEABCredentialResponse, error) {
	if keyID == "" {
		return nil, ErrEABKeyIDRequired
	}
	if hmacKey == "" {
		return nil, ErrEABHMACKeyRequired
	}
	eab, err := b.eabClient()
	if err != nil {
		return nil, err
	}
	resp, err := eab.ValidateCredential(b.conn.ctx, &platformv1.ValidateEABCredentialRequest{
		KeyId:   keyID,
		HmacKey: hmacKey,
	})
	if err != nil {
		return nil, err
	}
	if resp.GetValid() && resp.GetCredential() == nil {
		return nil, ErrEABValidWithoutCredential
	}
	return resp, nil
}

// CreateCredential creates an EAB credential for a profile and tenant
// (EABService.CreateCredential). The tenant is optional, as on the server
// and the web form: empty leaves it to the server. expiresInSeconds 0 means no expiry and
// hmacKeyLength 0 takes the server's default. The returned credential carries
// its HMAC key, which the server shows only at creation.
func (b *EABBinding) CreateCredential(profileID uint64, tenantID string, expiresInSeconds int64, hmacKeyLength int32) (*platformv1.EABCredential, error) {
	if profileID == 0 {
		return nil, ErrEABProfileRequired
	}
	if expiresInSeconds < 0 {
		return nil, ErrEABNegativeExpiry
	}
	eab, err := b.eabClient()
	if err != nil {
		return nil, err
	}
	resp, err := eab.CreateCredential(b.conn.ctx, &platformv1.CreateEABCredentialRequest{
		ProfileId:        profileID,
		TenantId:         tenantID,
		ExpiresInSeconds: expiresInSeconds,
		HmacKeyLength:    hmacKeyLength,
	})
	if err != nil {
		return nil, err
	}
	if resp.GetCredential() == nil {
		return nil, ErrEABNoCredentialCreated
	}
	return resp.GetCredential(), nil
}

// CleanupExpiredCredentials deletes the expired credentials of tenantID
// (every tenant the caller may manage when empty) and returns how many the
// server deleted.
func (b *EABBinding) CleanupExpiredCredentials(tenantID string) (int32, error) {
	eab, err := b.eabClient()
	if err != nil {
		return 0, err
	}
	resp, err := eab.CleanupExpiredCredentials(b.conn.ctx, &platformv1.CleanupExpiredEABCredentialsRequest{
		TenantId: tenantID,
	})
	if err != nil {
		return 0, err
	}
	if status := resp.GetStatus(); status != nil && !status.GetSuccess() {
		return 0, &EABCleanupError{Message: status.GetMessage()}
	}
	return resp.GetDeletedCount(), nil
}

// DeleteCredential deletes credential id. A refused delete the server
// reports in its status comes back as an EABStatusError.
func (b *EABBinding) DeleteCredential(id uint64) error {
	eab, err := b.eabClient()
	if err != nil {
		return err
	}
	resp, err := eab.DeleteCredential(b.conn.ctx, &platformv1.DeleteEABCredentialRequest{
		CredentialId: id,
	})
	if err != nil {
		return err
	}
	if status := resp.GetStatus(); status != nil && !status.GetSuccess() {
		return &EABStatusError{ID: id, Message: status.GetMessage()}
	}
	return nil
}

// EABStatusError reports that the EAB service answered a write on a
// credential with a failed status.
type EABStatusError struct {
	ID      uint64
	Message string
}

// EABCleanupError is the failed status of an expired-credential cleanup.
type EABCleanupError struct {
	Message string
}

// Error implements error.
func (e *EABCleanupError) Error() string {
	msg := "platformctl: the EAB service refused to clean up expired credentials"
	if e.Message != "" {
		msg += ": " + e.Message
	}
	return msg
}

// Error returns a human-readable description.
func (e *EABStatusError) Error() string {
	msg := "platformctl: the EAB service refused the change to credential " + strconv.FormatUint(e.ID, 10)
	if e.Message != "" {
		msg += ": " + e.Message
	}
	return msg
}

// NoEnrollmentURLError is returned when the EAB service answers an
// enrollment URL request without a URL.
type NoEnrollmentURLError struct {
	ID uint64
}

// Error returns a human-readable description.
func (e *NoEnrollmentURLError) Error() string {
	return "platformctl: the EAB service returned no enrollment URL for credential " + strconv.FormatUint(e.ID, 10)
}

// GetCredentialQRCode returns the QR code of credential id as a data URL
// the frontend shows in an <img>. size is the edge in pixels; 0 leaves the
// server's default.
func (b *EABBinding) GetCredentialQRCode(id uint64, size int32) (string, error) {
	eab, err := b.eabClient()
	if err != nil {
		return "", err
	}
	resp, err := eab.GetCredentialQRCode(b.conn.ctx, &platformv1.GetEABCredentialQRCodeRequest{
		CredentialId: id,
		Size:         size,
	})
	if err != nil {
		return "", err
	}
	if len(resp.GetQrCode()) == 0 {
		return "", &NoQRCodeError{ID: id}
	}
	contentType := resp.GetContentType()
	if contentType == "" {
		contentType = "image/png"
	}
	return "data:" + contentType + ";base64," + base64.StdEncoding.EncodeToString(resp.GetQrCode()), nil
}

// NoQRCodeError reports that the EAB service answered a QR code request
// with no image.
type NoQRCodeError struct {
	ID uint64
}

// Error returns a human-readable description.
func (e *NoQRCodeError) Error() string {
	return "platformctl: the EAB service returned no QR code for credential " + strconv.FormatUint(e.ID, 10)
}

// ErrEABKeyIDRequired is returned when an EAB key ID lookup has no key ID.
var ErrEABKeyIDRequired = errors.New("platformctl: an EAB key ID is required")

// ErrEABHMACKeyRequired is returned when a validation has no HMAC key.
var ErrEABHMACKeyRequired = errors.New("platformctl: an EAB HMAC key is required")

// ErrEABValidWithoutCredential is returned when the server says a key is
// valid but names no credential for it.
var ErrEABValidWithoutCredential = errors.New("platformctl: the EAB service reported a valid key with no credential")

// ErrEABProfileRequired is returned when a credential is created with no
// profile ID.
var ErrEABProfileRequired = errors.New("platformctl: an EAB profile ID is required")

// ErrEABNegativeExpiry is returned when a credential is created with a
// negative expiry.
var ErrEABNegativeExpiry = errors.New("platformctl: an EAB credential expiry cannot be negative")

// ErrEABNoCredentialCreated is returned when the server answers a create
// without the new credential.
var ErrEABNoCredentialCreated = errors.New("platformctl: the EAB service created no credential")

// NoCredentialForKeyError is returned when the EAB service answers a key ID
// lookup without a credential.
type NoCredentialForKeyError struct {
	KeyID string
}

// Error returns a human-readable description.
func (e *NoCredentialForKeyError) Error() string {
	return "platformctl: the EAB service returned no credential for key ID " + strconv.Quote(e.KeyID)
}

// NoCredentialReturnedError is returned when the EAB service answers a
// credential lookup without a credential.
type NoCredentialReturnedError struct {
	ID uint64
}

// Error returns a human-readable description.
func (e *NoCredentialReturnedError) Error() string {
	return "platformctl: the EAB service returned no credential for id " + strconv.FormatUint(e.ID, 10)
}
