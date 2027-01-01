package daemon

import (
	"context"

	"github.com/jeremyhahn/go-trusted-platform/pkg/eab"
	iammw "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/middleware/iam"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// eabCallerTenant returns the authenticated caller's tenant for an EAB RPC.
// It reads the gRPC, QUIC and MCP token contexts and the mTLS identity
// (callerTenant) and, failing those, the REST IAM session the web service
// puts on the request context. The second result is false for an unbound
// caller (the Unix-socket operator or a SkipIAMValidation context).
func eabCallerTenant(ctx context.Context) (string, bool) {
	if caller, bound := callerTenant(ctx); bound {
		return caller, true
	}
	if session, ok := iammw.GetSessionFromContext(ctx); ok && session != nil {
		return session.TenantID(), true
	}
	return "", false
}

// admitEABCaller refuses, before any store read or write, a caller that has
// no tenant to act in: an unbound caller without kernel peer credentials, the
// local operator of a daemon with no system tenant, and a bound caller with an
// empty tenant. A refused caller so cannot tell an unknown credential from an
// existing one, nor cause Validate to save a status change.
func admitEABCaller(ctx context.Context, systemTenantID string) error {
	_, err := scopeEABTenant(ctx, systemTenantID, "")
	return err
}

// eabTenantScope is the EAB tenant rule: every caller acts in one tenant, its
// own. A bound caller's tenant is the one its token, certificate or session
// carries, the system tenant included. An unbound caller is the local
// operator, whose tenant is the system tenant; scopeEABTenant admits one only
// with kernel peer credentials, so this pure rule never sees one without. A
// caller with no tenant is refused. An empty request becomes the caller's
// tenant, and a request for another tenant is refused.
func eabTenantScope(systemTenantID, caller string, bound bool, requested string) (string, error) {
	if !bound {
		caller = systemTenantID
	}
	if caller == "" {
		return "", ErrIAMTenantForbidden{Requested: requested}
	}
	if requested != "" && requested != caller {
		return "", ErrIAMTenantForbidden{Requested: requested}
	}
	return caller, nil
}

// scopeTenant applies scopeEABTenant with the service's system tenant and
// returns the tenant the RPC acts in. A refusal is codes.PermissionDenied.
func (s *EABGRPCService) scopeTenant(ctx context.Context, requested string) (string, error) {
	return scopeEABTenant(ctx, s.systemTenantID, requested)
}

// scopeEABTenant is the one EAB tenant decision the gRPC service and the MCP
// tools share: an unbound caller needs kernel peer credentials, and every
// caller is scoped by eabTenantScope. The tenant it returns is never empty. A
// refusal is codes.PermissionDenied.
func scopeEABTenant(ctx context.Context, systemTenantID, requested string) (string, error) {
	caller, bound := eabCallerTenant(ctx)
	if !bound {
		if err := admitUnboundCaller(ctx); err != nil {
			return "", err
		}
	}
	scoped, err := eabTenantScope(systemTenantID, caller, bound, requested)
	if err != nil {
		return "", status.Error(codes.PermissionDenied, err.Error())
	}
	return scoped, nil
}

// authorizeEABOwner refuses, with codes.PermissionDenied, a credential that
// does not belong to the tenant the caller acts in. A credential that names no
// tenant belongs to none.
func authorizeEABOwner(ctx context.Context, systemTenantID string, cred *eab.Credential) error {
	if cred == nil {
		return nil
	}
	scoped, err := scopeEABTenant(ctx, systemTenantID, cred.TenantID)
	if err != nil {
		return err
	}
	if cred.TenantID != scoped {
		return status.Error(codes.PermissionDenied, ErrIAMTenantForbidden{Requested: cred.TenantID}.Error())
	}
	return nil
}

// authorizeCredential applies authorizeEABOwner with the service's system
// tenant.
func (s *EABGRPCService) authorizeCredential(ctx context.Context, cred *eab.Credential) error {
	return authorizeEABOwner(ctx, s.systemTenantID, cred)
}

// ownedCredential refuses, before any mutation, credential id when a tenant
// other than the caller's owns it.
func (s *EABGRPCService) ownedCredential(ctx context.Context, id uint64) error {
	return eabCredentialOwned(ctx, s.service, s.systemTenantID, id, eabErrorToStatus)
}

// eabCredentialOwned is the per-credential tenant rule the gRPC and MCP EAB
// surfaces share: the caller is admitted (admitEABCaller) before the store is
// read, and must own the credential (authorizeEABOwner) or gets
// codes.PermissionDenied. A store failure is returned through storeErr so
// each surface keeps its own error shape.
func eabCredentialOwned(ctx context.Context, svc EABServicer, systemTenantID string, id uint64, storeErr func(error) error) error {
	if err := admitEABCaller(ctx, systemTenantID); err != nil {
		return err
	}
	cred, err := svc.Get(ctx, id)
	if err != nil {
		return storeErr(err)
	}
	return authorizeEABOwner(ctx, systemTenantID, cred)
}

// validateEABCredential checks a (KeyID, HMAC key) pair for the gRPC and MCP
// EAB surfaces. The owner is decided first, so the key, the status and the
// expiry of another tenant's credential are neither reported nor saved. A
// refusal is codes.PermissionDenied; invalid is the reason the pair is not
// usable, which each surface reports in-band.
func validateEABCredential(
	ctx context.Context,
	svc EABServicer,
	systemTenantID, keyID string,
	hmacKey []byte,
) (cred *eab.Credential, invalid, refusal error) {
	if err := admitEABCaller(ctx, systemTenantID); err != nil {
		return nil, nil, err
	}
	stored, err := svc.GetByKeyID(ctx, keyID)
	if err != nil {
		return nil, err, nil
	}
	if err := authorizeEABOwner(ctx, systemTenantID, stored); err != nil {
		return nil, nil, err
	}
	cred, err = svc.Validate(ctx, keyID, hmacKey)
	if err != nil {
		return nil, err, nil
	}
	if err := authorizeEABOwner(ctx, systemTenantID, cred); err != nil {
		return nil, nil, err
	}
	return cred, nil, nil
}
