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

package credentials

import (
	"context"
	"errors"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/bmc"

	quicbaas "github.com/jeremyhahn/go-quicbaas/sdk/go"
	sdkerrors "github.com/jeremyhahn/go-quicbaas/sdk/go/errors"
	baasservice "github.com/jeremyhahn/go-quicbaas/sdk/go/service"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// SecretsService is the narrow subset of the QuicBaaS SecretsService
// that QuicBaaSStore needs. Defined here so tests can substitute a
// minimal fake without pulling in the full QuicBaaS server surface.
type SecretsService interface {
	StoreSecret(ctx context.Context, req *baasservice.StoreSecretRequest) (*baasservice.StoreSecretResponse, error)
	GetSecret(ctx context.Context, req *baasservice.GetSecretRequest) (*baasservice.GetSecretResponse, error)
	DeleteSecret(ctx context.Context, req *baasservice.DeleteSecretRequest) (*baasservice.DeleteSecretResponse, error)
	ListSecrets(ctx context.Context, req *baasservice.ListSecretsRequest) (*baasservice.ListSecretsResponse, error)
	RotateSecret(ctx context.Context, req *baasservice.RotateSecretRequest) (*baasservice.RotateSecretResponse, error)
	ListSecretVersions(ctx context.Context, req *baasservice.ListSecretVersionsRequest) (*baasservice.ListSecretVersionsResponse, error)
}

// Compile-time assertion that baasservice.SecretsService satisfies the
// narrowed interface. If upstream removes any of these methods the
// project won't compile here, flagging the breakage early.
var _ SecretsService = (baasservice.SecretsService)(nil)

// QuicBaaSStore is a bmc.CredentialStore backed by the QuicBaaS
// SecretsService. Each BMC credential is persisted at path
// bmc.CredentialPath(name) with the Credentials value JSON-serialized
// into Secret.Data. Encryption at rest is provided by the underlying
// service.
type QuicBaaSStore struct {
	svc SecretsService
}

// Compile-time interface check.
var _ bmc.CredentialStore = (*QuicBaaSStore)(nil)

// NewQuicBaaSStore wraps svc in a bmc.CredentialStore. svc must be
// non-nil.
func NewQuicBaaSStore(svc SecretsService) (*QuicBaaSStore, error) {
	if svc == nil {
		return nil, bmc.ErrInvalidCredentials{Reason: "nil SecretsService"}
	}
	return &QuicBaaSStore{svc: svc}, nil
}

// Get retrieves the credentials stored at bmc.CredentialPath(name).
func (s *QuicBaaSStore) Get(ctx context.Context, name string) (*bmc.Credentials, error) {
	if name == "" {
		return nil, bmc.ErrInvalidCredentials{Reason: "empty name"}
	}
	resp, err := s.svc.GetSecret(ctx, &baasservice.GetSecretRequest{
		SecretID: bmc.CredentialPath(name),
	})
	if err != nil {
		if isNotFound(err) {
			return nil, bmc.ErrCredentialsNotFound{Name: name}
		}
		return nil, err
	}
	if len(resp.Data) == 0 {
		return nil, bmc.ErrCredentialsMalformed{Name: name, Reason: "record has no data"}
	}
	// UnmarshalCredentials zeros its input, including resp.Data below.
	// Copy so we don't corrupt the caller's response struct.
	buf := append([]byte(nil), resp.Data...)
	return bmc.UnmarshalCredentials(buf)
}

// Put stores credentials at bmc.CredentialPath(name). If the credential
// already exists, a new version is created via RotateSecret. For new
// credentials, StoreSecret is used to create the initial version.
// After return, the marshaled bytes are scrubbed from memory.
//
// A pending password is written in the same record and the same request as
// the current one, so no reader sees one without the other. The store takes
// ownership of creds (and destroys them after the write) only when Put
// returns nil.
//
// Put has no expected version to give: the secrets service offers no
// conditional write, so the later of two writers wins.
func (s *QuicBaaSStore) Put(ctx context.Context, name string, creds *bmc.Credentials) error {
	if name == "" {
		return bmc.ErrInvalidCredentials{Reason: "empty name"}
	}
	if creds == nil || !creds.IsAlive() {
		return bmc.ErrInvalidCredentials{Reason: "credentials are nil or destroyed"}
	}
	blob, err := bmc.MarshalCredentials(creds)
	if err != nil {
		return err
	}
	defer zeroBytes(blob)

	path := bmc.CredentialPath(name)
	unlock := lockPath(path)
	defer unlock()

	// Try RotateSecret first. If the secret does not exist yet,
	// fall back to StoreSecret for the initial version.
	_, err = s.svc.RotateSecret(ctx, &baasservice.RotateSecretRequest{
		SecretID: path,
		NewData:  blob,
		Metadata: map[string]string{
			"username": creds.Username,
			"rotated":  time.Now().UTC().Format(time.RFC3339),
		},
	})
	if err != nil {
		if isNotFound(err) {
			_, err = s.svc.StoreSecret(ctx, &baasservice.StoreSecretRequest{
				SecretID: path,
				Name:     path,
				Data:     blob,
			})
		}
	}
	if err != nil {
		return err
	}
	creds.Destroy()
	return nil
}

// Create stores creds at bmc.CredentialPath(name) only when no account
// is stored there, and answers bmc.ErrCredentialsExist otherwise. A read
// that fails for any reason other than absence, and a record with empty
// data, are returned as errors and nothing is written. The store takes
// ownership of creds (and destroys them after the write) only when
// Create returns nil.
//
// The secrets service has no create-only or compare-and-set write:
// StoreSecret writes a new version over an existing path. Create
// therefore holds a lock per credential path, shared by every
// QuicBaaSStore in this process, over its read and its write; Put holds
// the same lock. This covers concurrent creates within one process
// only. Two processes sharing one store are NOT covered: both can read
// "absent" and the later write wins.
func (s *QuicBaaSStore) Create(ctx context.Context, name string, creds *bmc.Credentials) error {
	if name == "" {
		return bmc.ErrInvalidCredentials{Reason: "empty name"}
	}
	if creds == nil || !creds.IsAlive() {
		return bmc.ErrInvalidCredentials{Reason: "credentials are nil or destroyed"}
	}
	path := bmc.CredentialPath(name)
	unlock := lockPath(path)
	defer unlock()

	resp, err := s.svc.GetSecret(ctx, &baasservice.GetSecretRequest{SecretID: path})
	switch {
	case err == nil && len(resp.Data) == 0:
		return bmc.ErrCredentialsMalformed{Name: name, Reason: "record has no data"}
	case err == nil:
		zeroBytes(resp.Data)
		return bmc.ErrCredentialsExist{Name: name}
	case !isNotFound(err):
		return err
	}

	blob, err := bmc.MarshalCredentials(creds)
	if err != nil {
		return err
	}
	defer zeroBytes(blob)
	if _, err := s.svc.StoreSecret(ctx, &baasservice.StoreSecretRequest{
		SecretID: path,
		Name:     path,
		Data:     blob,
	}); err != nil {
		return err
	}
	creds.Destroy()
	return nil
}

// pathLocks serializes Create and Put per credential path across every
// QuicBaaSStore in this process. Entries are counted and removed when
// no caller holds or waits for them.
var pathLocks = struct {
	mu sync.Mutex
	m  map[string]*pathLock
}{m: map[string]*pathLock{}}

type pathLock struct {
	mu   sync.Mutex
	refs int
}

// lockPath locks path and returns the function that unlocks it.
func lockPath(path string) func() {
	pathLocks.mu.Lock()
	l, ok := pathLocks.m[path]
	if !ok {
		l = &pathLock{}
		pathLocks.m[path] = l
	}
	l.refs++
	pathLocks.mu.Unlock()

	l.mu.Lock()
	return func() {
		l.mu.Unlock()
		pathLocks.mu.Lock()
		l.refs--
		if l.refs == 0 {
			delete(pathLocks.m, path)
		}
		pathLocks.mu.Unlock()
	}
}

// Delete soft-deletes the current version of credentials at
// bmc.CredentialPath(name). Previous versions are preserved for audit
// history. Not found is reported as a successful no-op.
func (s *QuicBaaSStore) Delete(ctx context.Context, name string) error {
	if name == "" {
		return bmc.ErrInvalidCredentials{Reason: "empty name"}
	}
	_, err := s.svc.DeleteSecret(ctx, &baasservice.DeleteSecretRequest{
		SecretID:          bmc.CredentialPath(name),
		PermanentlyDelete: false,
		AllVersions:       false,
	})
	if err != nil && !isNotFound(err) {
		return err
	}
	return nil
}

// List enumerates the names of all stored BMC credentials under the
// bmc.CredentialPrefix.
func (s *QuicBaaSStore) List(ctx context.Context) ([]string, error) {
	resp, err := s.svc.ListSecrets(ctx, &baasservice.ListSecretsRequest{
		Prefix: bmc.CredentialPrefix,
	})
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(resp.Secrets))
	for _, sec := range resp.Secrets {
		if sec == nil {
			continue
		}
		id := secretID(sec)
		if !strings.HasPrefix(id, bmc.CredentialPrefix) {
			continue
		}
		name := bmc.NameFromCredentialPath(id)
		if name != "" {
			out = append(out, name)
		}
	}
	return out, nil
}

// History returns ordered credential versions (newest first) for audit.
// Returns empty slice if the credential has no history.
func (s *QuicBaaSStore) History(ctx context.Context, name string) ([]bmc.CredentialVersion, error) {
	if name == "" {
		return nil, bmc.ErrInvalidCredentials{Reason: "empty name"}
	}
	resp, err := s.svc.ListSecretVersions(ctx, &baasservice.ListSecretVersionsRequest{
		SecretID: bmc.CredentialPath(name),
	})
	if err != nil {
		if isNotFound(err) {
			return []bmc.CredentialVersion{}, nil
		}
		return nil, err
	}
	out := make([]bmc.CredentialVersion, 0, len(resp.Versions))
	for _, v := range resp.Versions {
		if v == nil {
			continue
		}
		out = append(out, bmc.CredentialVersion{
			Version:   v.Version,
			CreatedAt: v.CreatedAt,
		})
	}
	// Sort newest first by version descending.
	sort.Slice(out, func(i, j int) bool {
		return out[i].Version > out[j].Version
	})
	return out, nil
}

// secretID extracts the path identity from a baasservice.Secret.
// Prefers SecretID (the stable key) and falls back to Name.
func secretID(sec *baasservice.Secret) string {
	if sec == nil {
		return ""
	}
	if sec.SecretID != "" {
		return sec.SecretID
	}
	return sec.Name
}

// isNotFound reports whether err says the secret is absent. It reads
// codes only, never text: the chain must carry at least one coded error
// (a quicbaas.DatabaseError, an SDK errors.QBError or a gRPC status) and
// every coded error in it must say not found. The walk takes the nearest
// coded error, refuses if its code is anything else, and goes on with
// that error's wrapped cause.
//
// The embedded service labels every failed read NotFound, an outage or
// a decryption failure included, but keeps the secrets manager's own
// coded error as the cause; that inner code tells absence (NotFound)
// from a failure (Timeout, Internal). A remote server sends only the
// outer code, so over a remote transport an outage that the server
// labels NotFound cannot be told from absence here.
func isNotFound(err error) bool {
	coded, absent := notFoundChain(err)
	return coded && absent
}

// notFoundChain walks err and reports whether it met a coded error and
// whether every coded error it met says not found. The branches of a
// joined error are independent failures, so each one must itself carry a
// not-found code: a branch without a code is an unexplained failure and
// refuses absence.
func notFoundChain(err error) (coded, absent bool) {
	if err == nil {
		return false, true
	}
	switch e := err.(type) {
	case *quicbaas.DatabaseError:
		if e.Code != quicbaas.ErrNotFound {
			return true, false
		}
		_, ok := notFoundChain(e.Err)
		return true, ok
	case *sdkerrors.QBError:
		if e.Code != sdkerrors.CodeNotFound {
			return true, false
		}
		_, ok := notFoundChain(e.Err)
		return true, ok
	}
	if gs, ok := err.(interface{ GRPCStatus() *status.Status }); ok {
		return true, gs.GRPCStatus().Code() == codes.NotFound
	}
	if multi, ok := err.(interface{ Unwrap() []error }); ok {
		coded, absent = false, true
		for _, inner := range multi.Unwrap() {
			c, a := notFoundChain(inner)
			coded = coded || c
			absent = absent && c && a
		}
		return coded, absent
	}
	return notFoundChain(errors.Unwrap(err))
}

// zeroBytes wipes b. Best-effort; compiler may elide if b is
// otherwise unreachable.
func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
