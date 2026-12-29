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

package app

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync"

	"github.com/jeremyhahn/go-trusted-platform/pkg/bmc"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore"
)

// errBMCDeviceAmbiguous is returned when the only enrollments at a BMC host
// record no port and more than one controller can own them.
type errBMCDeviceAmbiguous struct {
	host string
	port int
}

// Error returns the error message.
func (e errBMCDeviceAmbiguous) Error() string {
	return fmt.Sprintf("bmc: a device is enrolled at BMC host %q without a port, and it is not known to be the one on port %s; "+
		"enroll this controller again and name its device", e.host, bmcPortName(e.port))
}

// BMCCallerPrecondition marks the error as the caller's precondition, which
// the transports answer as a conflict.
func (errBMCDeviceAmbiguous) BMCCallerPrecondition() bool { return true }

// errBMCAccountOwnerUnknown is returned when the account stored under a bare
// BMC address can belong to more than one controller at that address.
type errBMCAccountOwnerUnknown struct {
	host string
}

// Error returns the error message.
func (e errBMCAccountOwnerUnknown) Error() string {
	return fmt.Sprintf("bmc: more than one controller uses address %q and the owner of the account stored under it is not known; "+
		"delete that stored account, then enroll each controller again and name its device", e.host)
}

// BMCCallerPrecondition marks the error as the caller's precondition, which
// the transports answer as a conflict.
func (errBMCAccountOwnerUnknown) BMCCallerPrecondition() bool { return true }

// bmcControllers finds which controller, a BMC host and port, a device
// enrollment or a stored account belongs to. Ports are as bmcControllerPort
// gives them.
type bmcControllers struct {
	// devices lists every device record.
	devices func(ctx context.Context) ([]*entities.Device, error)
	// profiles lists every device profile. Nil means there are none.
	profiles func(ctx context.Context) ([]*entities.DeviceProfile, error)
}

// bmcControllers returns the lookup over the platform's own records.
func (app *App) bmcControllers() bmcControllers {
	return bmcControllers{devices: app.listDevicesForBMCTrust, profiles: app.listProfilesForBMCTrust}
}

// bmcHTTPSPort is the standard HTTPS port of a BMC.
const bmcHTTPSPort = 443

// bmcControllerPort returns the HTTPS port of cfg's controller. The standard
// ports of one controller (0, 443 and 623) are all 443. Redfish on port 623
// is another controller and keeps its port. An IPMI service on a UDP port of
// its own has no known HTTPS port: its port is negative, so it never equals
// the HTTPS port of the same number.
func bmcControllerPort(cfg *bmc.Config) int {
	if bmc.IPMIOnOwnPort(cfg) {
		return -cfg.Port
	}
	return bmcEndpointPort(bmc.HTTPSEndpoint(cfg))
}

// bmcEnrolledPort returns the port of the enrolled controller as
// bmcControllerPort gives it, or 0 when the enrollment records none.
func bmcEnrolledPort(e *entities.BMCEnrollment) int {
	if e.IPMIPort {
		return -e.Port
	}
	return e.Port
}

// bmcPortName returns a port of bmcControllerPort for a message or an account
// owner, with "udp-" before the port of an IPMI service on a port of its own.
func bmcPortName(port int) string {
	if port < 0 {
		return "udp-" + strconv.Itoa(-port)
	}
	return strconv.Itoa(port)
}

// bmcEndpointPort returns the port of a host:port endpoint, or 0 when it has
// none.
func bmcEndpointPort(endpoint string) int {
	_, port, err := net.SplitHostPort(endpoint)
	if err != nil {
		return 0
	}
	n, err := strconv.Atoi(port)
	if err != nil {
		return 0
	}
	return n
}

// bmcTrustPort returns the port the TOFU pin and the TLSA records of the
// controller at a host:port endpoint are kept under: its HTTPS port, and the
// standard one for an endpoint without a port.
func bmcTrustPort(endpoint string) uint16 {
	_, port, err := net.SplitHostPort(endpoint)
	if err != nil {
		return bmcHTTPSPort
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 {
		return bmcHTTPSPort
	}
	return uint16(n)
}

// ownsBareAddress reports whether the account of the controller on the HTTPS
// port is stored under the address alone. Only the one on 443 is, which IPMI
// on port 623 shares: bmcControllerPort gives 623 for Redfish on that port
// alone, a controller of its own.
func ownsBareAddress(port int) bool {
	return port == 0 || port == bmcHTTPSPort
}

// enrolledDevice returns the device enrolled at the controller at host and
// port, or nil when there is none. An enrollment stored before the port was
// recorded matches only when no other controller can own it: it is the one
// such enrollment at the host, the controller has the standard port, and no
// profile puts another controller at the host. Otherwise the match is
// refused.
func (c bmcControllers) enrolledDevice(ctx context.Context, host string, port int) (*entities.Device, error) {
	if c.devices == nil || host == "" {
		return nil, nil
	}
	devs, err := c.devices(ctx)
	if err != nil {
		return nil, err
	}
	var noPort []*entities.Device
	for _, dev := range devs {
		if dev == nil || dev.BMCEnrollment == nil || dev.BMCEnrollment.Host != host {
			continue
		}
		switch bmcEnrolledPort(dev.BMCEnrollment) {
		case port:
			return dev, nil
		case 0:
			noPort = append(noPort, dev)
		}
	}
	if len(noPort) == 0 {
		return nil, nil
	}
	if len(noPort) > 1 || !ownsBareAddress(port) {
		return nil, errBMCDeviceAmbiguous{host: host, port: port}
	}
	shared, err := c.hasOtherController(ctx, host)
	if err != nil {
		return nil, err
	}
	if shared {
		return nil, errBMCDeviceAmbiguous{host: host, port: port}
	}
	return noPort[0], nil
}

// otherEnrollments returns the enrollments at host of the devices other than
// deviceID.
func (c bmcControllers) otherEnrollments(ctx context.Context, host string, deviceID uint64) ([]*entities.BMCEnrollment, error) {
	if c.devices == nil {
		return nil, nil
	}
	devs, err := c.devices(ctx)
	if err != nil {
		return nil, err
	}
	var others []*entities.BMCEnrollment
	for _, dev := range devs {
		if dev != nil && dev.ID != deviceID && dev.BMCEnrollment != nil && dev.BMCEnrollment.Host == host {
			others = append(others, dev.BMCEnrollment)
		}
	}
	return others, nil
}

// hasOtherController reports whether a profile puts a controller with a
// nonstandard port at host.
func (c bmcControllers) hasOtherController(ctx context.Context, host string) (bool, error) {
	if c.profiles == nil {
		return false, nil
	}
	profiles, err := c.profiles(ctx)
	if err != nil {
		return false, err
	}
	for _, p := range profiles {
		if p == nil || p.BMC == nil || p.BMC.Address != host {
			continue
		}
		port := bmcControllerPort(&bmc.Config{
			Address: host, Port: p.BMC.EffectivePort(), Protocol: bmc.Protocol(p.BMC.Protocol),
		})
		if !ownsBareAddress(port) {
			return true, nil
		}
	}
	return false, nil
}

// checkBareAccount refuses the account stored under the bare address host
// when it is not known to be the account of the controller on 443. Before
// accounts were kept per port, every controller at an address stored its
// account there. The account's own owner record settles it, and no record is
// listed for that. An account without one, stored before owners were
// recorded, is the controller's only when no profile and no enrollment puts
// another controller at the address. A device enrolled on 443 is no proof:
// an enrollment is recorded also when its credentials step was skipped.
func (c bmcControllers) checkBareAccount(ctx context.Context, host string, creds *bmc.Credentials) error {
	if creds != nil && creds.Controller != "" {
		if creds.Controller != bmc.HTTPSEndpoint(&bmc.Config{Address: host}) {
			return errBMCAccountOwnerUnknown{host: host}
		}
		return nil
	}
	if c.devices != nil {
		devs, err := c.devices(ctx)
		if err != nil {
			return err
		}
		for _, dev := range devs {
			if dev == nil || dev.BMCEnrollment == nil {
				continue
			}
			if e := dev.BMCEnrollment; e.Host == host && !ownsBareAddress(bmcEnrolledPort(e)) {
				return errBMCAccountOwnerUnknown{host: host}
			}
		}
	}
	shared, err := c.hasOtherController(ctx, host)
	if err != nil {
		return err
	}
	if shared {
		return errBMCAccountOwnerUnknown{host: host}
	}
	return nil
}

// ownedCredentialStore is a bmc.CredentialStore whose Get never answers with
// an account that can belong to another controller at the same address.
type ownedCredentialStore struct {
	bmc.CredentialStore
	controllers bmcControllers

	// verified holds, by bare address, the fingerprint of an account without
	// an owner record that checkBareAccount found to be the one of the
	// controller on 443. It is kept in memory and not written to the record:
	// the store has no conditional write, so writing the owner could undo a
	// password change made in between.
	verified sync.Map
}

// checkBareAccount is bmcControllers.checkBareAccount for creds, read from
// the bare address host. An account that passed is not checked again while it
// keeps its user name and password, so a poll does not list every device and
// profile each time. A refusal is checked again on the next read.
func (s *ownedCredentialStore) checkBareAccount(ctx context.Context, host string, creds *bmc.Credentials) error {
	fingerprint, ok := accountFingerprint(creds)
	if ok {
		if v, found := s.verified.Load(host); found && v == fingerprint {
			return nil
		}
	}
	if err := s.controllers.checkBareAccount(ctx, host, creds); err != nil {
		return err
	}
	if ok {
		s.verified.Store(host, fingerprint)
	}
	return nil
}

// accountFingerprintKey is the key of accountFingerprint, new in each process.
var accountFingerprintKey = sync.OnceValue(func() []byte { return []byte(rand.Text()) })

// accountFingerprint returns a keyed digest of the user name and password of
// an account without an owner record, and false when creds is not one or its
// password cannot be read.
func accountFingerprint(creds *bmc.Credentials) ([sha256.Size]byte, bool) {
	var sum [sha256.Size]byte
	if creds == nil || creds.Controller != "" || creds.Password == nil {
		return sum, false
	}
	mac := hmac.New(sha256.New, accountFingerprintKey())
	err := creds.Password.Open(func(password []byte) error {
		// The length keeps the user name and the password apart.
		if _, err := fmt.Fprintf(mac, "%d:%s", len(creds.Username), creds.Username); err != nil {
			return err
		}
		_, err := mac.Write(password)
		return err
	})
	if err != nil {
		return sum, false
	}
	mac.Sum(sum[:0])
	return sum, true
}

// Get returns the account stored under name. The account under a bare address
// is refused while its owner is not known. So is the lookup of a controller
// on another port that has no account of its own: the one under the bare
// address can be its account, and the caller would otherwise go on with the
// profile's, which can be an old one.
func (s *ownedCredentialStore) Get(ctx context.Context, name string) (*bmc.Credentials, error) {
	creds, err := s.CredentialStore.Get(ctx, name)
	host, _, splitErr := net.SplitHostPort(name)
	if splitErr != nil {
		// A bare address.
		if err != nil {
			return nil, err
		}
		if err := s.checkBareAccount(ctx, name, creds); err != nil {
			if creds != nil {
				creds.Destroy()
			}
			return nil, err
		}
		return creds, nil
	}
	var notFound bmc.ErrCredentialsNotFound
	if !errors.As(err, &notFound) {
		return creds, err
	}
	bare, bareErr := s.CredentialStore.Get(ctx, host)
	if bareErr != nil {
		if errors.As(bareErr, &notFound) {
			return nil, err
		}
		return nil, bareErr
	}
	ownerErr := s.checkBareAccount(ctx, host, bare)
	if bare != nil {
		bare.Destroy()
	}
	if ownerErr != nil {
		return nil, ownerErr
	}
	return nil, err
}

// listProfilesForBMCTrust lists the device profiles searched for the
// controllers at a BMC host. No profile service means no profiles.
func (app *App) listProfilesForBMCTrust(ctx context.Context) ([]*entities.DeviceProfile, error) {
	sr, err := app.ServiceRegistry()
	if err != nil {
		return nil, err
	}
	svc := sr.ProfileService()
	if svc == nil {
		return nil, nil
	}
	return allPages(ctx, func(ctx context.Context, q datastore.PageQuery) ([]*entities.DeviceProfile, bool, error) {
		page, err := svc.Page(ctx, q)
		if err != nil {
			return nil, false, err
		}
		return page.Entities, page.HasMore, nil
	})
}
