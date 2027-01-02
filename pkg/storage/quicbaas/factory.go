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
	"errors"
	"fmt"
	"sync"

	quicbaas "github.com/jeremyhahn/go-quicbaas/sdk/go"
	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"

	devicedao "github.com/jeremyhahn/go-trusted-platform/pkg/device/dao"
	dnsdao "github.com/jeremyhahn/go-trusted-platform/pkg/dns/dao"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/serializer"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore/entities"
)

// Factory implements datastore.Factory backed by QuicBaaS.
// It manages the lifecycle of the QuicBaaS client and provides
// access to specialized DAOs for each entity type.
//
// The Factory supports two modes of operation:
// 1. Embedded mode (default): Manages an embedded QuicBaaS server
// 2. Remote mode: Connects to an external QuicBaaS server via SDK
//
// All modes use the SDK-based Storage interface for DAO operations,
// providing a unified abstraction over embedded and remote transports.
type Factory struct {
	// Embedded server manager (embedded mode only)
	embeddedServer *EmbeddedServer

	// SDK-based client for all modes
	client *Client

	// SDK client wrapper for advanced operations
	sdkClient *SDKClient

	// Storage interface for DAO operations (SDK-based for all modes)
	storage Storage

	logger *logging.Logger
	config *Config

	// qrdb data store adopted at Start; serves the facade DAOs.
	kvStore quicbaas.QRDBKVStore

	// Lazy-initialized DAOs
	userDAO          datastore.UserDAO
	registrationDAO  datastore.RegistrationDAO
	invitationDAO    datastore.InvitationDAO
	webAuthnDAO      datastore.WebAuthnDAO
	deviceDAO        devicedao.DeviceDAO
	deviceProfileDAO devicedao.DeviceProfileDAO
	templateDAO      devicedao.DeviceTemplateDAO
	zoneDAO          dnsdao.ZoneDAO

	// deviceIndexes selects the indexed qrdb device DAOs over the raw-key
	// ones. NewFactory sets it from deviceQRDBIndexesServed; tests set it.
	deviceIndexes bool

	mu     sync.RWMutex
	closed bool
	// stopping records that a Stop has begun, or that a failed Start could
	// not shut down what it started; closed is set only once every part has
	// stopped, so a Stop after a failed shutdown tries that shutdown again.
	// While stopping, Start is refused and the DAO getters answer
	// ErrFactoryStopping.
	stopping bool

	// The parts a shutdown has stopped: stopParts skips them, so a later
	// Stop shuts down again only the parts whose shutdown failed (#3430).
	storageDown, sdkClientDown, clientDown, serverDown bool
}

// NewFactory creates a new QuicBaaS-backed datastore factory.
// The factory manages the QuicBaaS client lifecycle.
//
// For embedded mode (default), this creates and manages an embedded QuicBaaS server.
// For remote modes, this creates an SDK client connected to an external server.
//
// The optional ca parameter injects an external Certificate Authority into the
// embedded QuicBaaS server. When provided, QuicBaaS skips its internal CA
// bootstrap and uses the given CA for TLS certificate operations. The CA must
// have already been initialized (Load or Init called) before being passed here.
// Pass nil when no external CA is needed or in remote transport modes.
func NewFactory(config *Config, logger *logging.Logger, ca xkmssdk.TrustedCA) (*Factory, error) {
	if err := config.Validate(); err != nil {
		return nil, err
	}

	factory := &Factory{
		config:        config,
		logger:        logger,
		deviceIndexes: deviceQRDBIndexesServed,
	}

	// Create client for all modes
	client, err := NewClient(config, logger)
	if err != nil {
		return nil, err
	}
	factory.client = client

	// For embedded mode, create the embedded server manager
	if config.IsEmbedded() {
		if ca != nil {
			embeddedServer, err := NewEmbeddedServerWithCA(config, logger, ca)
			if err != nil {
				return nil, err
			}
			factory.embeddedServer = embeddedServer
		} else {
			embeddedServer, err := NewEmbeddedServer(config, logger)
			if err != nil {
				return nil, err
			}
			factory.embeddedServer = embeddedServer
		}
	}

	return factory, nil
}

// Start initializes the QuicBaaS client and makes the factory ready for use.
// This must be called before any DAO methods.
//
// For embedded mode, this starts the embedded QuicBaaS server and creates
// an SDK client wrapping the embedded service.
// For remote modes, this creates the SDK client connection.
//
// All modes use SDK-based storage for DAO operations, providing a unified
// abstraction that supports all transports (embedded, Unix, gRPC, REST, QUIC).
//
// Start on a running factory changes nothing and returns nil.
func (f *Factory) Start(ctx context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	// A factory whose Stop failed part way is not restarted.
	if f.closed || f.stopping {
		return ErrFactoryClosed{}
	}
	// A running factory stays as it is: starting its parts again could fail,
	// and the rollback would then stop the server its callers use (#3668).
	if f.storage != nil && f.storage.IsStarted() && f.kvStore != nil {
		return nil
	}
	// This start opens a new datastore: a DAO cached on an earlier one would
	// keep answering from it.
	f.dropDAOs()

	clientUp, serverUp, err := f.startParts(ctx)
	if err == nil {
		return nil
	}

	// Shut down what this Start brought up, and only that. A part whose
	// shutdown fails is kept, and the factory left stopping: Start is
	// refused from now on, a Stop shuts that part down again, and its
	// error is returned with the start error rather than dropped (#3427).
	f.clientDown, f.serverDown = !clientUp, !serverUp
	if stopErr := f.stopParts(context.Background()); stopErr != nil {
		f.stopping = true
		return errors.Join(err, stopErr)
	}
	f.storage, f.kvStore, f.sdkClient = nil, nil, nil
	f.storageDown, f.sdkClientDown, f.clientDown, f.serverDown = false, false, false, false
	// The rollback may have stopped the embedded server, which closes it
	// for good: a start that failed after the server came up, or a server
	// whose start-up cleanup failed and whose shutdown here succeeded. The
	// factory stays open, so a fresh embedded server is put in its place and
	// the next Start builds a new one, rather than answering
	// ErrServerClosed for ever (#3481). The same holds for a client the
	// rollback stopped: a start that failed after the client came up (#3556).
	if f.embeddedServer != nil {
		f.embeddedServer.renew()
	}
	if f.client != nil {
		f.client.renew()
	}
	return err
}

// dropDAOs forgets the cached DAOs, so the getters build them again on the
// datastore attached then. The caller holds f.mu.
func (f *Factory) dropDAOs() {
	f.userDAO = nil
	f.registrationDAO = nil
	f.invitationDAO = nil
	f.webAuthnDAO = nil
	f.deviceDAO = nil
	f.deviceProfileDAO = nil
	f.templateDAO = nil
	f.zoneDAO = nil
}

// startParts brings up, in order, the embedded server (embedded mode), the
// client, the SDK client wrapper and the SDK storage, then adopts the qrdb
// data store. It reports whether the client and the embedded server came
// up, so a failed Start shuts down only what it started. f.mu is held.
func (f *Factory) startParts(ctx context.Context) (clientUp, serverUp bool, err error) {
	if f.config.IsEmbedded() {
		// For embedded mode, start the embedded server first, then the
		// client on the embedded service.
		if err := f.embeddedServer.Start(ctx); err != nil {
			// A server whose failed start could not shut it down
			// still owns its resources: it is reported up, so the
			// failed Start shuts it down again and keeps it if that
			// fails too (#3466).
			return false, f.embeddedServer.holdsServer(), err
		}
		serverUp = true
		if err := f.client.StartWithService(ctx, f.embeddedServer.Service()); err != nil {
			return false, serverUp, err
		}
		clientUp = true
		sdkClient, err := NewSDKClientWithEmbeddedServer(f.config, f.embeddedServer)
		if err != nil {
			return clientUp, serverUp, err
		}
		f.sdkClient = sdkClient
	} else {
		// For remote modes, start the client directly.
		if err := f.client.Start(ctx); err != nil {
			return false, false, err
		}
		clientUp = true
		sdkClient, err := NewSDKClient(f.config, nil)
		if err != nil {
			return clientUp, serverUp, err
		}
		f.sdkClient = sdkClient
	}

	// Create and start SDK-based storage for DAO operations (all modes
	// use SDK).
	sdkStorage, err := NewSDKStorage(f.sdkClient.Client())
	if err != nil {
		return clientUp, serverUp, err
	}
	if err := sdkStorage.Start(ctx); err != nil {
		return clientUp, serverUp, err
	}
	f.storage = sdkStorage

	// Adopt the qrdb data store: the user, registration, WebAuthn and
	// invitation types are served from it. Fail closed on error.
	store, err := openDataStore(f.sdkClient.Client())
	if err == nil {
		err = f.adoptQRDBStore(ctx, store)
	}
	if err != nil {
		return clientUp, serverUp, err
	}
	f.warnLegacyKVRecords(ctx, sdkStorage)
	return clientUp, serverUp, nil
}

// warnLegacyKVRecords logs a warning for each facade entity type that still
// holds records in the KV service. Those records were written before the
// factory served the type from the qrdb data store, and are no longer read
// (owner ruling 1872: a development deployment is wiped and redeployed). It
// returns the types found; a probe that fails is logged and skipped.
func (f *Factory) warnLegacyKVRecords(ctx context.Context, legacy Storage) []string {
	var found []string
	for _, typ := range facadeEntityTypes {
		entities, _, err := legacy.List(ctx, typ, 1, "", 0)
		if err != nil {
			if f.logger != nil {
				f.logger.Debug("quicbaas factory: legacy KV probe failed", "entity_type", typ, "error", err)
			}
			continue
		}
		if len(entities) == 0 {
			continue
		}
		found = append(found, typ)
		if f.logger != nil {
			f.logger.Warn("quicbaas factory: records stored through the KV service are no longer read; "+
				"this type is served from the qrdb data store, so wipe and redeploy",
				"entity_type", typ)
		}
	}
	return found
}

// openDataStore obtains the qrdb data store from the SDK client. Tests
// replace it to make a start fail after the client came up.
var openDataStore = func(client quicbaas.Client) (quicbaas.QRDBKVStore, error) {
	return client.DataStore()
}

// adoptQRDBStore makes the qrdb data store the factory's store for the user,
// registration, WebAuthn and invitation DAOs and points the client's facade at it, so
// those types are read and written only at their slash-separated qrdb keys.
// The store stays sealed until the barrier gate unseals it after Start.
func (f *Factory) adoptQRDBStore(_ context.Context, store quicbaas.QRDBKVStore) error {
	if store == nil {
		return fmt.Errorf("adopt qrdb store: store cannot be nil")
	}
	f.kvStore = store
	if f.client != nil {
		f.client.setFacadeStore(store)
	}
	return nil
}

// Stop gracefully shuts down the QuicBaaS client.
func (f *Factory) Stop(ctx context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	if f.closed {
		return nil
	}
	f.stopping = true
	if err := f.stopParts(ctx); err != nil {
		return err
	}
	f.closed = true
	return nil
}

// stopParts shuts down the parts not yet stopped: the SDK storage, the SDK
// client wrapper, the client and, in embedded mode, the embedded server.
// Every part is tried even when one fails. A part that stops is marked
// down, so no later Stop stops it twice; a part whose shutdown fails stays
// up for the next Stop to retry, and its error is returned (#3430), so the
// caller keeps the factory until every part has stopped. f.mu is held.
func (f *Factory) stopParts(ctx context.Context) error {
	var errs []error
	if f.storage != nil && !f.storageDown {
		if err := f.storage.Stop(ctx); err != nil {
			errs = append(errs, fmt.Errorf("stop SDK storage: %w", err))
		} else {
			f.storageDown = true
		}
	}
	if f.sdkClient != nil && !f.sdkClientDown {
		if err := f.sdkClient.Close(); err != nil {
			errs = append(errs, fmt.Errorf("close SDK client: %w", err))
		} else {
			f.sdkClientDown = true
		}
	}
	if f.client != nil && !f.clientDown {
		if err := f.client.Stop(ctx); err != nil {
			errs = append(errs, fmt.Errorf("stop client: %w", err))
		} else {
			f.clientDown = true
		}
	}
	if f.config.IsEmbedded() && f.embeddedServer != nil && !f.serverDown {
		if err := f.embeddedServer.Stop(ctx); err != nil {
			errs = append(errs, err)
		} else {
			f.serverDown = true
		}
	}
	return errors.Join(errs...)
}

// daoRefusal answers why a DAO getter refuses: the factory is closed, or a
// Stop has begun, or a failed one left parts running, so its storage and
// clients may already be closed (#3430). f.mu is held.
func (f *Factory) daoRefusal() error {
	if f.closed {
		return ErrFactoryClosed{}
	}
	if f.stopping {
		return ErrFactoryStopping{}
	}
	return nil
}

// UserDAO returns the user DAO, creating it lazily if needed.
func (f *Factory) UserDAO() (datastore.UserDAO, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if err := f.daoRefusal(); err != nil {
		return nil, err
	}

	if f.storage == nil {
		return nil, ErrStorageNotStarted{}
	}

	if f.kvStore == nil {
		return nil, ErrStorageNotStarted{}
	}

	if f.userDAO == nil {
		dao, err := NewQRDBGenericDAO(f.kvStore, entityTypeUser, func() *entities.User { return entities.NewUser("") })
		if err != nil {
			return nil, err
		}
		f.userDAO = dao
	}
	return f.userDAO, nil
}

// RegistrationDAO returns the registration DAO, creating it lazily if needed.
func (f *Factory) RegistrationDAO() (datastore.RegistrationDAO, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if err := f.daoRefusal(); err != nil {
		return nil, err
	}

	if f.storage == nil {
		return nil, ErrStorageNotStarted{}
	}

	if f.kvStore == nil {
		return nil, ErrStorageNotStarted{}
	}

	if f.registrationDAO == nil {
		dao, err := NewQRDBGenericDAO(f.kvStore, entityTypeRegistration, func() *entities.Registration { return &entities.Registration{} })
		if err != nil {
			return nil, err
		}
		f.registrationDAO = dao
	}
	return f.registrationDAO, nil
}

// InvitationDAO returns the invitation DAO, creating it lazily if needed.
func (f *Factory) InvitationDAO() (datastore.InvitationDAO, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if err := f.daoRefusal(); err != nil {
		return nil, err
	}

	if f.storage == nil {
		return nil, ErrStorageNotStarted{}
	}

	if f.kvStore == nil {
		return nil, ErrStorageNotStarted{}
	}

	if f.invitationDAO == nil {
		dao, err := NewQRDBInvitationDAO(f.kvStore)
		if err != nil {
			return nil, err
		}
		f.invitationDAO = dao
	}
	return f.invitationDAO, nil
}

// WebAuthnDAO returns the WebAuthn DAO, creating it lazily if needed.
func (f *Factory) WebAuthnDAO() (datastore.WebAuthnDAO, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if err := f.daoRefusal(); err != nil {
		return nil, err
	}

	if f.storage == nil {
		return nil, ErrStorageNotStarted{}
	}

	if f.kvStore == nil {
		return nil, ErrStorageNotStarted{}
	}

	if f.webAuthnDAO == nil {
		dao, err := NewQRDBGenericDAO(f.kvStore, entityTypeWebAuthn, func() *entities.Blob { return &entities.Blob{} })
		if err != nil {
			return nil, err
		}
		f.webAuthnDAO = dao
	}
	return f.webAuthnDAO, nil
}

// rawDeviceStorage is the storage of the raw-key device, device profile and
// device template DAOs: the factory's storage at the configured consistency
// level (quicbaas.consistency-level). The other raw-key DAOs stay
// linearizable, whatever the configuration says. f.mu is held.
func (f *Factory) rawDeviceStorage() Storage {
	sdk, ok := f.storage.(*SDKStorage)
	if !ok {
		return f.storage
	}
	return consistentStorage{SDKStorage: sdk, level: f.client.toSDKConsistency(f.config.ConsistencyLevel)}
}

// DeviceDAO returns the device DAO, creating it lazily if needed.
func (f *Factory) DeviceDAO() (devicedao.DeviceDAO, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if err := f.daoRefusal(); err != nil {
		return nil, err
	}

	if f.storage == nil {
		return nil, ErrStorageNotStarted{}
	}

	if f.deviceDAO == nil {
		if !f.deviceIndexes {
			f.deviceDAO = NewDeviceDAO(f.rawDeviceStorage(), f.logger)
			return f.deviceDAO, nil
		}
		if f.kvStore == nil {
			return nil, ErrStorageNotStarted{}
		}
		dao, err := NewQRDBDeviceDAO(f.kvStore)
		if err != nil {
			return nil, err
		}
		f.deviceDAO = dao
	}
	return f.deviceDAO, nil
}

// DeviceProfileDAO returns the device profile DAO, creating it lazily if needed.
func (f *Factory) DeviceProfileDAO() (devicedao.DeviceProfileDAO, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if err := f.daoRefusal(); err != nil {
		return nil, err
	}

	if f.storage == nil {
		return nil, ErrStorageNotStarted{}
	}

	if f.deviceProfileDAO == nil {
		if !f.deviceIndexes {
			f.deviceProfileDAO = NewDeviceProfileDAO(f.rawDeviceStorage(), f.logger)
			return f.deviceProfileDAO, nil
		}
		if f.kvStore == nil {
			return nil, ErrStorageNotStarted{}
		}
		dao, err := NewQRDBDeviceProfileDAO(f.kvStore)
		if err != nil {
			return nil, err
		}
		f.deviceProfileDAO = dao
	}
	return f.deviceProfileDAO, nil
}

// DeviceTemplateDAO returns the device template DAO, creating it lazily if
// needed. Like DeviceDAO it serves the raw-key DAO until the device indexes
// are served, then the qrdb one.
func (f *Factory) DeviceTemplateDAO() (devicedao.DeviceTemplateDAO, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if err := f.daoRefusal(); err != nil {
		return nil, err
	}

	if f.storage == nil {
		return nil, ErrStorageNotStarted{}
	}

	if f.templateDAO == nil {
		if !f.deviceIndexes {
			f.templateDAO = NewDeviceTemplateDAO(f.rawDeviceStorage(), f.logger)
			return f.templateDAO, nil
		}
		if f.kvStore == nil {
			return nil, ErrStorageNotStarted{}
		}
		dao, err := NewQRDBDeviceTemplateDAO(f.kvStore)
		if err != nil {
			return nil, err
		}
		f.templateDAO = dao
	}
	return f.templateDAO, nil
}

// deviceQRDBIndexesServed is the default of Factory.deviceIndexes, which
// selects the device, device profile and device template DAOs. While
// false, the getters serve the raw-key DAOs and the client facade does not
// list the device types: the embedded qrdb store has no index service yet, so
// the indexed DAOs cannot be built on it ("IndexServicer must not be nil").
// The device services of pkg/app follow it: their pkg/device.Datastore takes
// its DAOs from this factory.
// Flip it with the store that serves indexes, in the same change that
//   - adds the device, device profile and device template types to
//     facadeEntityTypes;
//   - makes records written at the raw keys resolve through the indexes.
const deviceQRDBIndexesServed = false

// ZoneDAO returns the zone DAO, creating it lazily if needed.
func (f *Factory) ZoneDAO() (dnsdao.ZoneDAO, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if err := f.daoRefusal(); err != nil {
		return nil, err
	}

	if f.storage == nil {
		return nil, ErrStorageNotStarted{}
	}

	if f.zoneDAO == nil {
		if !zoneQRDBIndexesServed {
			f.zoneDAO = NewZoneDAO(f.storage, f.logger)
			return f.zoneDAO, nil
		}
		if f.kvStore == nil {
			return nil, ErrStorageNotStarted{}
		}
		dao, err := NewQRDBZoneDAO(f.kvStore)
		if err != nil {
			return nil, err
		}
		f.zoneDAO = dao
	}
	return f.zoneDAO, nil
}

// zoneQRDBIndexesServed selects the zone DAO. While false, ZoneDAO serves
// the raw-key zone DAO and the client facade does not list the zone type:
// the embedded qrdb store has no index service yet, so no indexed DAO can be
// built on it (#2735, "IndexServicer must not be nil"). Flip it with #2735,
// in the same change that adds entityTypeZone to facadeEntityTypes.
const zoneQRDBIndexesServed = false

// SerializerType returns the serializer type used by this factory.
// QuicBaaS stores data as JSON internally.
func (f *Factory) SerializerType() serializer.SerializerType {
	return serializer.SERIALIZER_JSON
}

// Client returns the underlying QuicBaaS client.
// This is useful for advanced operations or testing.
func (f *Factory) Client() *Client {
	return f.client
}

// QuicBaaSClient returns the QuicBaaS client as an interface.
// This method satisfies FactoryInterface and enables mocking in tests.
func (f *Factory) QuicBaaSClient() ClientInterface {
	return f.client
}

// SDK returns the underlying go-quicbaas SDK client.
// This provides access to all 28 QuicBaaS services via the unified SDK interface.
// Returns nil if the factory has not been started.
func (f *Factory) SDK() quicbaas.Client {
	f.mu.RLock()
	defer f.mu.RUnlock()

	if f.sdkClient == nil {
		return nil
	}
	return f.sdkClient.Client()
}

// SDKClient returns the SDKClient wrapper.
// This provides access to the SDK client with additional helper methods.
func (f *Factory) SDKClient() *SDKClient {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.sdkClient
}

// EmbeddedServer returns the embedded server manager.
// Returns nil for remote transport modes.
func (f *Factory) EmbeddedServer() *EmbeddedServer {
	return f.embeddedServer
}

// DANEPublisher returns the lazy DANE publisher adapter registered with the
// embedded QuicBaaS server, or nil for remote transport modes (which manage
// their own DANE publication server-side). The platform installs the live
// DNS-backed backend via the adapter's SetBackend once the DNS service exists.
func (f *Factory) DANEPublisher() *DANEPublisherAdapter {
	if f.embeddedServer == nil {
		return nil
	}
	return f.embeddedServer.DANEPublisher()
}

// ContainerAttestor returns the container attestor adapter registered with
// the embedded QuicBaaS server, or nil for remote transport modes (whose
// server registers its own attestor). The platform installs its fleet
// attestor via the adapter's SetAttestor once the attestation surface exists.
func (f *Factory) ContainerAttestor() *ContainerAttestorAdapter {
	if f.embeddedServer == nil {
		return nil
	}
	return f.embeddedServer.ContainerAttestor()
}

// Transport returns the transport type being used.
func (f *Factory) Transport() Transport {
	return f.config.Transport
}

// IsEmbedded returns true if the factory is using embedded mode.
func (f *Factory) IsEmbedded() bool {
	return f.config.IsEmbedded()
}

// DataDir returns the database directory path from the client configuration.
func (f *Factory) DataDir() string {
	return f.config.DataDir
}

// IsStarted returns true if the factory has been started.
func (f *Factory) IsStarted() bool {
	f.mu.RLock()
	defer f.mu.RUnlock()

	// Check if storage is ready (all modes use SDK-based storage)
	return f.storage != nil && f.storage.IsStarted()
}

// Storage returns the SDK-based storage interface used by DAOs.
// This provides unified access to QuicBaaS via the SDK for all transport modes.
func (f *Factory) Storage() Storage {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.storage
}

// IsClosed returns true if the factory has been closed.
func (f *Factory) IsClosed() bool {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.closed
}

// Config returns the configuration used to create this factory.
func (f *Factory) Config() *Config {
	return f.config
}

// SetCA replaces the Certificate Authority used by the running embedded
// QuicBaaS server. The new CA is propagated atomically into the live
// CertificateService adapter so subsequent SDK certificate operations
// (e.g. Security().Certificate().IssueCertificate()) are issued against it.
//
// This is used by platformd's serve command to inject the platform CA after
// App.Init() completes: QuicBaaS starts without a CA to serve early KMS /
// Secrets requests, then the platform CA is loaded and injected here before
// provisionDaemonIdentity runs.
//
// Returns ErrFactoryClosed when the factory has been stopped, an error from
// EmbeddedServer.SetCA in embedded mode (e.g. server not started, TLS
// disabled), or nil when operating in remote transport mode (the remote
// server manages its own CA). Passing nil is a no-op.
func (f *Factory) SetCA(ca xkmssdk.TrustedCA) error {
	if ca == nil {
		return nil
	}

	f.mu.RLock()
	defer f.mu.RUnlock()

	if f.closed {
		return ErrFactoryClosed{}
	}

	// Only embedded mode has a server-side CA adapter to update.
	if !f.config.IsEmbedded() || f.embeddedServer == nil {
		return nil
	}

	return f.embeddedServer.SetCA(ca)
}

// ActiveCA returns the embedded server's ceremony CA, or nil in remote mode,
// once closed, or without an embedded server.
func (f *Factory) ActiveCA() xkmssdk.TrustedCA {
	f.mu.RLock()
	defer f.mu.RUnlock()
	if f.closed || !f.config.IsEmbedded() || f.embeddedServer == nil {
		return nil
	}
	return f.embeddedServer.ActiveCA()
}

// RestoreCA puts prev back as the embedded server's ceremony CA (nil clears
// it) without UpdateCA, undoing the store of a SetCA that failed. It is a
// no-op in remote mode, once closed, or without an embedded server.
func (f *Factory) RestoreCA(prev xkmssdk.TrustedCA) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	if f.closed || !f.config.IsEmbedded() || f.embeddedServer == nil {
		return
	}
	f.embeddedServer.RestoreActiveCA(prev)
}
