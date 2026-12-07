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

package quicbaas

import (
	"context"
	"fmt"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"
	trustedca "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/acme"
)

// Compile-time interface check.
var _ trustedca.ACMEStorageFactory = (*QRDBFactory)(nil)

// guardedCreator is the guarded-write capability the qrdb DAO's SaveIfAbsent
// asserts for (go-qrdb kvstore.AtomicKVStore). It is declared here because
// this package may not import go-qrdb directly. A store missing any of the
// three methods is refused by SaveIfAbsent, so the factory refuses it too.
type guardedCreator interface {
	PutIfAbsent(ctx context.Context, key string, value []byte) (bool, error)
	CompareAndDelete(ctx context.Context, key string, expected []byte) (bool, error)
	CompareAndSwap(ctx context.Context, key string, expected, next []byte) (bool, error)
}

// QRDBFactory implements trustedca.ACMEStorageFactory over a qrdb KVStore.
//
// Account, order, authorization and certificate DAOs are qrdb GenericDAOs
// (quicbaassdk.NewDAO), so Page, Count and the index queries are the qrdb
// DAO's own: this path does no in-memory paging. The account, order and
// authorization DAOs implement ACMECreator: Create goes through SaveIfAbsent
// and is the create path; Save is a plain update (see createOnceDAO).
// Challenges are qrdb entities scoped per account like orders. Nonces and
// external account bindings stay on the object-store Factory.
//
// System tenant only. A tenant gets its own qrdb database from row 1 (#2412),
// never a key prefix. No serve.go or app.go caller switches to this factory
// until the SDK's DataStore() offers PutIfAbsent.
type QRDBFactory struct {
	store   quicbaassdk.QRDBKVStore
	objects trustedca.ACMEStorageFactory
}

// NewQRDBFactory returns a QRDBFactory over store, delegating nonces and
// external account bindings to objects. It refuses a nil store or
// objects factory with NilStorageError, and a store with no guarded create
// with ErrGuardedCreateUnavailable.
func NewQRDBFactory(store quicbaassdk.QRDBKVStore, objects trustedca.ACMEStorageFactory) (*QRDBFactory, error) {
	if store == nil || isNilFactory(objects) {
		return nil, NilStorageError{}
	}
	if _, ok := store.(guardedCreator); !ok {
		return nil, ErrGuardedCreateUnavailable
	}
	return &QRDBFactory{store: store, objects: objects}, nil
}

// AccountDAO returns the ACME account DAO; its
// Create (ACMECreator) goes through SaveIfAbsent and refuses a key another
// account holds (DuplicateAccountKeyError, see accountKeyDAO).
func (f *QRDBFactory) AccountDAO() (trustedca.GenericDAO[*trustedca.ACMEAccountEntity], error) {
	inner, err := quicbaassdk.NewDAO(f.store, "acme_accounts",
		func() *trustedca.ACMEAccountEntity { return &trustedca.ACMEAccountEntity{} })
	if err != nil {
		return nil, err
	}
	return newAccountKeyDAO(inner, f.store)
}

// OrderDAO returns the ACME order DAO of one account; its
// Create (ACMECreator) goes through SaveIfAbsent.
func (f *QRDBFactory) OrderDAO(accountID uint64) (trustedca.GenericDAO[*trustedca.ACMEOrderEntity], error) {
	if accountID == 0 {
		return nil, trustedca.DAOInvalidEntityIDError{
			EntityType: "order",
			Reason:     "account ID must be non-zero",
		}
	}
	inner, err := quicbaassdk.NewDAO(f.store, fmt.Sprintf("acme_orders_%d", accountID),
		func() *trustedca.ACMEOrderEntity { return &trustedca.ACMEOrderEntity{} })
	if err != nil {
		return nil, err
	}
	return newCreateOnceDAO(inner, "order"), nil
}

// AuthorizationDAO returns the ACME authorization DAO of one account; its
// Create (ACMECreator) goes through SaveIfAbsent.
func (f *QRDBFactory) AuthorizationDAO(accountID uint64) (trustedca.GenericDAO[*trustedca.ACMEAuthorizationEntity], error) {
	if accountID == 0 {
		return nil, trustedca.DAOInvalidEntityIDError{
			EntityType: "authorization",
			Reason:     "account ID must be non-zero",
		}
	}
	inner, err := quicbaassdk.NewDAO(f.store, fmt.Sprintf("acme_authorizations_%d", accountID),
		func() *trustedca.ACMEAuthorizationEntity { return &trustedca.ACMEAuthorizationEntity{} })
	if err != nil {
		return nil, err
	}
	return newCreateOnceDAO(inner, "authorization"), nil
}

// CertificateDAO returns the qrdb DAO for ACME certificates. Create goes
// through SaveIfAbsent, so an issued certificate ID is written once; Save
// (revocation status updates) stays a plain put until CompareAndSwap lands.
func (f *QRDBFactory) CertificateDAO() (trustedca.GenericDAO[*trustedca.ACMECertificateEntity], error) {
	inner, err := quicbaassdk.NewDAO(f.store, "acme_certificates",
		func() *trustedca.ACMECertificateEntity { return &trustedca.ACMECertificateEntity{} })
	if err != nil {
		return nil, err
	}
	return newCreateOnceDAO(inner, "certificate"), nil
}

// ChallengeDAO returns the qrdb challenge DAO of one account. Creates go
// through SaveIfAbsent; a zero account ID is refused.
func (f *QRDBFactory) ChallengeDAO(accountID uint64) (trustedca.GenericDAO[*trustedca.ACMEChallengeEntity], error) {
	if accountID == 0 {
		return nil, trustedca.DAOInvalidEntityIDError{
			EntityType: "challenge",
			Reason:     "account ID must be non-zero",
		}
	}
	inner, err := quicbaassdk.NewDAO(f.store, fmt.Sprintf("acme_challenges_%d", accountID),
		func() *trustedca.ACMEChallengeEntity { return &trustedca.ACMEChallengeEntity{} })
	if err != nil {
		return nil, err
	}
	return newCreateOnceDAO(inner, "challenge"), nil
}

// NonceDAO returns the qrdb nonce DAO; creates go through SaveIfAbsent.
// Nonces are short-lived replay guards, so the object-store migration does
// not copy them.
func (f *QRDBFactory) NonceDAO() (trustedca.GenericDAO[*trustedca.ACMENonceEntity], error) {
	inner, err := quicbaassdk.NewDAO(f.store, "acme_nonces",
		func() *trustedca.ACMENonceEntity { return &trustedca.ACMENonceEntity{} })
	if err != nil {
		return nil, err
	}
	return newCreateOnceDAO(inner, "nonce"), nil
}

// ExternalAccountBindingDAO delegates to the object-store Factory (row 5, #2416).
func (f *QRDBFactory) ExternalAccountBindingDAO() (trustedca.GenericDAO[*trustedca.ACMEExternalAccountBinding], error) {
	return f.objects.ExternalAccountBindingDAO()
}
