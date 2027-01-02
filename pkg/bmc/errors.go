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

package bmc

import "fmt"

// ErrInvalidConfig indicates an invalid BMC configuration field.
type ErrInvalidConfig struct {
	Field  string
	Reason string
}

func (e ErrInvalidConfig) Error() string {
	if e.Field != "" {
		return fmt.Sprintf("bmc: invalid configuration for %s: %s", e.Field, e.Reason)
	}
	return fmt.Sprintf("bmc: invalid configuration: %s", e.Reason)
}

// ErrConnectionFailed indicates a BMC connection failure.
type ErrConnectionFailed struct {
	Address string
	Cause   error
}

func (e ErrConnectionFailed) Error() string {
	msg := "bmc: connection failed"
	if e.Address != "" {
		msg = fmt.Sprintf("%s to %s", msg, e.Address)
	}
	if e.Cause != nil {
		msg = fmt.Sprintf("%s: %v", msg, e.Cause)
	}
	return msg
}

func (e ErrConnectionFailed) Unwrap() error {
	return e.Cause
}

// ErrClientClosed indicates the BMC client has been closed.
type ErrClientClosed struct{}

func (e ErrClientClosed) Error() string {
	return "bmc: client is closed"
}

// ErrPowerOperation indicates a power management operation failure.
type ErrPowerOperation struct {
	Operation string
	Cause     error
}

func (e ErrPowerOperation) Error() string {
	msg := "bmc: power operation failed"
	if e.Operation != "" {
		msg = fmt.Sprintf("bmc: power %s failed", e.Operation)
	}
	if e.Cause != nil {
		msg = fmt.Sprintf("%s: %v", msg, e.Cause)
	}
	return msg
}

func (e ErrPowerOperation) Unwrap() error {
	return e.Cause
}

// ErrBootDevice indicates a boot device operation failure.
type ErrBootDevice struct {
	Device string
	Cause  error
}

func (e ErrBootDevice) Error() string {
	msg := "bmc: boot device operation failed"
	if e.Device != "" {
		msg = fmt.Sprintf("bmc: boot device %s failed", e.Device)
	}
	if e.Cause != nil {
		msg = fmt.Sprintf("%s: %v", msg, e.Cause)
	}
	return msg
}

func (e ErrBootDevice) Unwrap() error {
	return e.Cause
}

// ErrVirtualMedia indicates a virtual media operation failure.
type ErrVirtualMedia struct {
	Operation string
	Cause     error
}

func (e ErrVirtualMedia) Error() string {
	msg := "bmc: virtual media operation failed"
	if e.Operation != "" {
		msg = fmt.Sprintf("bmc: virtual media %s failed", e.Operation)
	}
	if e.Cause != nil {
		msg = fmt.Sprintf("%s: %v", msg, e.Cause)
	}
	return msg
}

func (e ErrVirtualMedia) Unwrap() error {
	return e.Cause
}

// ErrBootOverrideUnsupported is returned by a vendor-specific boot
// override backend when it cannot route the requested device (the
// Supermicro OEM IPMI command only accepts PXE on X10 firmware). The
// Redfish dispatch layer treats this as a soft failure and falls through
// to the standard DMTF PATCH path.
type ErrBootOverrideUnsupported struct {
	Backend string
	Vendor  string
	Device  string
	Reason  string
	// Cause is set when the backend was refused for a device its command
	// does route, and nil when the command cannot route the device. The
	// dispatch layer falls through to the PATCH only without a cause.
	Cause error
}

// Unwrap returns the refusal that kept the backend from a device it routes.
func (e ErrBootOverrideUnsupported) Unwrap() error { return e.Cause }

func (e ErrBootOverrideUnsupported) Error() string {
	msg := "bmc: boot override unsupported"
	if e.Backend != "" {
		msg = fmt.Sprintf("%s: backend=%s", msg, e.Backend)
	}
	if e.Vendor != "" {
		msg = fmt.Sprintf("%s vendor=%s", msg, e.Vendor)
	}
	if e.Device != "" {
		msg = fmt.Sprintf("%s device=%s", msg, e.Device)
	}
	if e.Reason != "" {
		msg = fmt.Sprintf("%s: %s", msg, e.Reason)
	}
	return msg
}

// ErrUnknownBootOverrideStrategy is returned by SetBootDevice when the
// resolved quirk names a BootOverrideStrategy that has no backend in
// bootOverrideBackends. The registry is static, so this is a defect in
// pkg/quirks/registry.go that must fail loudly rather than silently
// degrade to the Redfish PATCH the strategy exists to work around.
type ErrUnknownBootOverrideStrategy struct {
	Strategy string
}

func (e ErrUnknownBootOverrideStrategy) Error() string {
	return fmt.Sprintf("bmc: unknown boot override strategy %q (not registered in bootOverrideBackends)", e.Strategy)
}

// ErrUEFIBootClearUnsupported is returned by ClearUEFIBootEntries when
// the BMC does not advertise a Redfish BiosReset action and the
// platform has no vendor-specific fallback wired for the resolved
// quirk. The orchestrator catches this and either falls back to a
// vendor CGI implementation (Fix C) or surfaces it to the operator.
type ErrUEFIBootClearUnsupported struct {
	Manufacturer string
	Model        string
	Cause        error
}

func (e ErrUEFIBootClearUnsupported) Error() string {
	msg := "bmc: UEFI NVRAM boot-entry clear unsupported"
	if e.Manufacturer != "" || e.Model != "" {
		msg = fmt.Sprintf("%s on %s/%s", msg, e.Manufacturer, e.Model)
	}
	if e.Cause != nil {
		msg = fmt.Sprintf("%s: %v", msg, e.Cause)
	}
	return msg
}

func (e ErrUEFIBootClearUnsupported) Unwrap() error {
	return e.Cause
}

// ErrEKNotExposed indicates the BMC offers no way to read the host TPM's
// Endorsement Key certificate. Redfish has no standard property for it and
// IPMI has no command, so a caller falls back to an operator-supplied EK
// or to first use. Protocol names the client that answered.
type ErrEKNotExposed struct {
	Protocol string
}

func (e ErrEKNotExposed) Error() string {
	return fmt.Sprintf("bmc: %s BMC does not expose the host TPM EK certificate", e.Protocol)
}

// ErrInventory indicates a failure retrieving BMC inventory data.
type ErrInventory struct {
	Cause error
}

func (e ErrInventory) Error() string {
	msg := "bmc: inventory retrieval failed"
	if e.Cause != nil {
		msg = fmt.Sprintf("%s: %v", msg, e.Cause)
	}
	return msg
}

func (e ErrInventory) Unwrap() error {
	return e.Cause
}

// ErrProfileNotFound indicates a device profile was not found.
type ErrProfileNotFound struct {
	ProfileID uint64
}

func (e ErrProfileNotFound) Error() string {
	return fmt.Sprintf("bmc: profile not found: %d", e.ProfileID)
}

// ErrProfileLookup is returned when the profile store fails to read a
// profile for a reason other than its absence (a storage fault). It is not
// ErrProfileNotFound: the caller must see an operational failure, not a
// missing profile.
type ErrProfileLookup struct {
	ProfileID uint64
	Cause     error
}

func (e ErrProfileLookup) Error() string {
	return fmt.Sprintf("bmc: profile %d lookup failed: %v", e.ProfileID, e.Cause)
}

func (e ErrProfileLookup) Unwrap() error { return e.Cause }

// ErrConnectionAccount indicates a write that would change or remove the
// account a BMC profile itself connects with: the stored profile credential
// would no longer authenticate, locking the profile out of its BMC.
type ErrConnectionAccount struct {
	ProfileID uint64
	Slot      uint8
}

func (e ErrConnectionAccount) Error() string {
	return fmt.Sprintf("bmc: user slot %d is the connection account of profile %d; change it in the profile instead", e.Slot, e.ProfileID)
}

// As lets errors.As also match a connection-account refusal as
// ErrInvalidConfig on the slot field, so callers that treat it as the
// caller's input error keep working.
func (e ErrConnectionAccount) As(target any) bool {
	if t, ok := target.(*ErrInvalidConfig); ok {
		*t = ErrInvalidConfig{Field: "slot", Reason: e.Error()}
		return true
	}
	return false
}

// ErrEnrollDeviceHostMismatch is returned when an enrollment names a device
// whose BMC enrollment records a different BMC host than the profile's:
// enrolling would silently move that device's enrollment off the other
// host. Clear the device's enrollment (restore) or name the right device.
type ErrEnrollDeviceHostMismatch struct {
	DeviceID     uint64
	EnrolledHost string
	Host         string
}

func (e ErrEnrollDeviceHostMismatch) Error() string {
	return fmt.Sprintf("bmc enroll: device %d is enrolled at BMC host %q, not %q; restore that BMC or name the device enrolled at %q",
		e.DeviceID, e.EnrolledHost, e.Host, e.Host)
}

// ErrSlotOccupied indicates a create on a BMC user slot that already holds
// a user: creating there would overwrite the existing account.
type ErrSlotOccupied struct {
	ProfileID uint64
	Slot      uint8
}

func (e ErrSlotOccupied) Error() string {
	return fmt.Sprintf("bmc: user slot %d of profile %d is already in use", e.Slot, e.ProfileID)
}

// ErrRedfishInvalidSlot is returned when a Redfish account operation names
// slot 0, which no Redfish account uses.
type ErrRedfishInvalidSlot struct {
	Slot uint8
}

func (e ErrRedfishInvalidSlot) Error() string {
	return fmt.Sprintf("bmc: invalid Redfish account slot %d", e.Slot)
}

// ErrRedfishPending is returned when a Redfish service answers an account
// write with 202 Accepted: the change runs as a task and has not taken
// effect yet. TaskMonitor is the Location the service gave, if any.
type ErrRedfishPending struct {
	Method      string
	Path        string
	TaskMonitor string
}

func (e ErrRedfishPending) Error() string {
	if e.TaskMonitor == "" {
		return fmt.Sprintf("bmc: Redfish %s %s was accepted as a task and has not completed", e.Method, e.Path)
	}
	return fmt.Sprintf("bmc: Redfish %s %s was accepted as a task (monitor %s) and has not completed", e.Method, e.Path, e.TaskMonitor)
}

// ErrRedfishTaskFailed is returned when the task a Redfish service ran for
// an accepted account write ended without completing (Exception, Killed,
// Cancelled, or Completed with a Critical status).
type ErrRedfishTaskFailed struct {
	Path        string
	TaskMonitor string
	State       string
	Status      string
}

func (e ErrRedfishTaskFailed) Error() string {
	return fmt.Sprintf("bmc: Redfish task %s for %s ended %s (status %q); the change did not complete", e.TaskMonitor, e.Path, e.State, e.Status)
}

// ErrRedfishUnconditional is returned when a Redfish account read gives no
// ETag before a disable: the PATCH could not be made conditional on the
// account that was checked, so it is not sent.
type ErrRedfishUnconditional struct {
	Path string
}

func (e ErrRedfishUnconditional) Error() string {
	return fmt.Sprintf("bmc: Redfish account %s has no ETag; a disable is written only on the version that was checked", e.Path)
}

// ErrRedfishAccountChanged is returned when a Redfish account no longer is
// what an earlier read showed (a conditional write failed with 412, or the
// service answered for another account), so the write was not made.
type ErrRedfishAccountChanged struct {
	Path   string
	Reason string
}

func (e ErrRedfishAccountChanged) Error() string {
	return fmt.Sprintf("bmc: Redfish account %s changed: %s", e.Path, e.Reason)
}

// ErrInvalidBootDevice indicates an unrecognized boot device value.
type ErrInvalidBootDevice struct {
	Device string
}

func (e ErrInvalidBootDevice) Error() string {
	return fmt.Sprintf("bmc: invalid boot device: %s", e.Device)
}

// ErrInvalidPowerState indicates an unrecognized power state value.
type ErrInvalidPowerState struct {
	State string
}

func (e ErrInvalidPowerState) Error() string {
	return fmt.Sprintf("bmc: invalid power state: %s", e.State)
}

// ErrNilConfig indicates a nil configuration was provided.
type ErrNilConfig struct{}

func (e ErrNilConfig) Error() string {
	return "bmc: configuration is nil"
}

// ErrUnsupportedOperation indicates the requested operation is not supported
// by the current BMC protocol.
type ErrUnsupportedOperation struct {
	Operation string
}

func (e ErrUnsupportedOperation) Error() string {
	return fmt.Sprintf("bmc: unsupported operation: %s", e.Operation)
}

// ErrConsoleInUse indicates that the serial console of the machine is already
// open. It does not say by whom.
type ErrConsoleInUse struct{}

func (e ErrConsoleInUse) Error() string {
	return "bmc: the serial console of this machine is already open"
}

// ErrConsoleMachineChanged indicates that a profile was changed to name
// another controller while its console was being opened.
type ErrConsoleMachineChanged struct {
	ProfileID uint64
}

func (e ErrConsoleMachineChanged) Error() string {
	return fmt.Sprintf("bmc: profile %d was changed to another controller while its console was being opened", e.ProfileID)
}

// ErrConsoleProfileStore indicates that the profile store cannot name a
// profile's controller without reading its account, so no console opens.
type ErrConsoleProfileStore struct{}

// Error returns the error message.
func (ErrConsoleProfileStore) Error() string {
	return "bmc: the profile store cannot name the controller without its account"
}

// ErrNoConsole indicates that the controller has no serial console over the
// protocol its profile names.
type ErrNoConsole struct {
	Protocol Protocol
}

func (e ErrNoConsole) Error() string {
	return fmt.Sprintf("bmc: the controller has no serial console over %s", e.Protocol)
}

// ErrSensorRead indicates a failure reading sensor data from the BMC.
type ErrSensorRead struct {
	Cause error
}

func (e ErrSensorRead) Error() string {
	msg := "bmc: sensor read failed"
	if e.Cause != nil {
		msg = fmt.Sprintf("%s: %v", msg, e.Cause)
	}
	return msg
}

func (e ErrSensorRead) Unwrap() error {
	return e.Cause
}

// ErrFRURead indicates a failure reading or parsing FRU data.
type ErrFRURead struct {
	Reason string
	Cause  error
}

func (e ErrFRURead) Error() string {
	msg := "bmc: FRU read failed"
	if e.Reason != "" {
		msg = fmt.Sprintf("%s: %s", msg, e.Reason)
	}
	if e.Cause != nil {
		msg = fmt.Sprintf("%s: %v", msg, e.Cause)
	}
	return msg
}

func (e ErrFRURead) Unwrap() error {
	return e.Cause
}

// ErrSDRParse indicates a failure parsing an SDR record.
type ErrSDRParse struct {
	Reason string
}

func (e ErrSDRParse) Error() string {
	return fmt.Sprintf("bmc: SDR parse failed: %s", e.Reason)
}

// ErrIPMIShortResponse indicates an IPMI command returned fewer bytes
// than required to interpret the response.
type ErrIPMIShortResponse struct {
	Command string
	Got     int
	Want    int
}

func (e ErrIPMIShortResponse) Error() string {
	return fmt.Sprintf("bmc: %s response too short: got %d bytes, want >=%d",
		e.Command, e.Got, e.Want)
}

// ErrCredentialsNotFound indicates no credentials are stored under the
// requested name.
type ErrCredentialsNotFound struct {
	Name string
}

func (e ErrCredentialsNotFound) Error() string {
	return fmt.Sprintf("bmc: credentials not found: %s", e.Name)
}

// ErrCredentialsExist indicates a create-only write found an account
// already stored under the name and wrote nothing.
type ErrCredentialsExist struct {
	Name string
}

func (e ErrCredentialsExist) Error() string {
	return fmt.Sprintf("bmc: credentials already stored: %s", e.Name)
}

// ErrCredentialsMalformed indicates the store holds a record under the
// name that cannot be an account (for example, a record with no data).
// It is a failed read, not an absence.
type ErrCredentialsMalformed struct {
	Name   string
	Reason string
}

func (e ErrCredentialsMalformed) Error() string {
	return fmt.Sprintf("bmc: stored credentials malformed: %s: %s", e.Name, e.Reason)
}

// ErrInvalidCredentials indicates a credential value or operation
// failed validation.
type ErrInvalidCredentials struct {
	Reason string
}

func (e ErrInvalidCredentials) Error() string {
	return "bmc: invalid credentials: " + e.Reason
}

// ErrInvalidRotationConfig indicates a required RotationEngine
// dependency was missing or out of range.
type ErrInvalidRotationConfig struct {
	Field  string
	Reason string
}

func (e ErrInvalidRotationConfig) Error() string {
	return fmt.Sprintf("bmc: invalid rotation config %s: %s", e.Field, e.Reason)
}

// ErrRotationGenerate indicates password generation failed.
type ErrRotationGenerate struct {
	Cause error
}

func (e ErrRotationGenerate) Error() string {
	return fmt.Sprintf("bmc: rotation password generation failed: %v", e.Cause)
}

func (e ErrRotationGenerate) Unwrap() error { return e.Cause }

// ErrRotationInProgress indicates that a rotation of the credential stored
// under Name is running in this process. The second one did nothing.
type ErrRotationInProgress struct {
	Name string
}

func (e ErrRotationInProgress) Error() string {
	return fmt.Sprintf("bmc: a rotation of the credential of %s is already running", e.Name)
}

// BMCCallerPrecondition marks the error as the caller's precondition: the
// request can succeed once the rotation has ended.
func (ErrRotationInProgress) BMCCallerPrecondition() bool { return true }

// ErrRotationStoreAhead indicates that the write of the pending password
// failed. The rotation did not touch the BMC, and the current password is
// still its password. A write whose answer was lost can have stored the
// pending password; the next rotation then answers ErrCredentialUncertain.
type ErrRotationStoreAhead struct {
	Cause error
}

func (e ErrRotationStoreAhead) Error() string {
	return fmt.Sprintf("bmc: rotation store-ahead failed (BMC untouched): %v", e.Cause)
}

func (e ErrRotationStoreAhead) Unwrap() error { return e.Cause }

// ErrRotationConnect indicates a session could not be established
// during a rotation phase (apply, verify).
type ErrRotationConnect struct {
	Phase string
	Cause error
}

func (e ErrRotationConnect) Error() string {
	return fmt.Sprintf("bmc: rotation connect failed in %s phase: %v", e.Phase, e.Cause)
}

func (e ErrRotationConnect) Unwrap() error { return e.Cause }

// ErrRotationApply indicates the SetUserPassword call failed.
type ErrRotationApply struct {
	Cause error
}

func (e ErrRotationApply) Error() string {
	return fmt.Sprintf("bmc: rotation apply failed: %v", e.Cause)
}

func (e ErrRotationApply) Unwrap() error { return e.Cause }

// ErrRotationVerify indicates authentication with the new password
// failed after SetUserPassword appeared to succeed.
type ErrRotationVerify struct {
	Cause error
}

func (e ErrRotationVerify) Error() string {
	return fmt.Sprintf("bmc: rotation verify failed: %v", e.Cause)
}

func (e ErrRotationVerify) Unwrap() error { return e.Cause }

// ErrRotationReverted indicates a rotation that ended before the controller
// can have taken the new password: no session was opened, or the controller
// refused the command. The controller and the store both hold the password
// they held before. Cause is why the rotation ended.
type ErrRotationReverted struct {
	Cause error
}

func (e ErrRotationReverted) Error() string {
	return fmt.Sprintf("bmc: rotation changed nothing, the prior password stays: %v", e.Cause)
}

func (e ErrRotationReverted) Unwrap() error { return e.Cause }

// ErrRotationStoreCurrent indicates the store write that ends a rotation
// failed: the one that makes the proven password current, or the one that
// drops the pending password after a refusal.
type ErrRotationStoreCurrent struct {
	Cause error
}

func (e ErrRotationStoreCurrent) Error() string {
	return fmt.Sprintf("bmc: rotation could not store the current password: %v", e.Cause)
}

func (e ErrRotationStoreCurrent) Unwrap() error { return e.Cause }

// ErrCredentialUncertain indicates that the record stored under Name holds
// the current password and a pending one, because a rotation did not finish:
// one of the two is the controller's. No rotation starts in this state. Cause
// is what left the rotation unfinished; it is nil when an earlier rotation
// did.
type ErrCredentialUncertain struct {
	Name  string
	Cause error
}

func (e ErrCredentialUncertain) Error() string {
	msg := fmt.Sprintf("bmc: the credential of %s is uncertain: a rotation did not finish and both passwords are kept", e.Name)
	if e.Cause != nil {
		msg = fmt.Sprintf("%s: %v", msg, e.Cause)
	}
	return msg
}

func (e ErrCredentialUncertain) Unwrap() error { return e.Cause }

// BMCCallerPrecondition marks the error as the caller's precondition: the same
// request fails until the credential is settled.
func (ErrCredentialUncertain) BMCCallerPrecondition() bool { return true }

// ErrPasswordsRefused indicates that the controller refused the current and
// the pending password of an unfinished rotation.
type ErrPasswordsRefused struct{}

func (ErrPasswordsRefused) Error() string {
	return "the controller refused the current and the pending password"
}

// ErrCredentialSettleStore indicates that the credential store failed while
// the credential stored under Name was settled. Its text leaves out the
// store's own, because it reaches the client.
type ErrCredentialSettleStore struct {
	Name  string
	Cause error
}

func (e ErrCredentialSettleStore) Error() string {
	return fmt.Sprintf("bmc: the credential store failed while the credential of %s was settled", e.Name)
}

func (e ErrCredentialSettleStore) Unwrap() error { return e.Cause }

// ErrAutoCertResolve indicates AutoCertManager could not determine the
// BMC vendor or reach the service root during backend resolution.
type ErrAutoCertResolve struct {
	Cause error
}

func (e ErrAutoCertResolve) Error() string {
	return fmt.Sprintf("bmc: auto-cert backend resolution failed: %v", e.Cause)
}

func (e ErrAutoCertResolve) Unwrap() error { return e.Cause }

// ErrAutoCertCGIGated indicates auto mode resolved to CertBackendSMCCGI
// but the SMC CGI path is gated behind hardware validation.
type ErrAutoCertCGIGated struct {
	Vendor Vendor
}

func (e ErrAutoCertCGIGated) Error() string {
	return fmt.Sprintf("bmc: auto-cert resolved to smc-cgi for vendor %s but CGI fallback is disabled pending hardware validation; set backend: smc-cgi explicitly to override",
		e.Vendor)
}

// ErrAutoCertBackendUnavailable indicates no factory is registered for
// the requested CertBackend. The caller probably forgot a side-effect
// import of the backend subpackage.
type ErrAutoCertBackendUnavailable struct {
	Backend CertBackend
}

func (e ErrAutoCertBackendUnavailable) Error() string {
	return fmt.Sprintf("bmc: no factory registered for backend %q (missing side-effect import?)", e.Backend)
}

// ErrAutoCertAllBackendsFailed indicates both the primary and fallback
// backends failed to replace the cert.
type ErrAutoCertAllBackendsFailed struct {
	Primary   CertBackend
	Fallback  CertBackend
	PrimaryE  error
	FallbackE error
}

func (e ErrAutoCertAllBackendsFailed) Error() string {
	return fmt.Sprintf("bmc: all backends failed: primary=%s (%v); fallback=%s (%v)",
		e.Primary, e.PrimaryE, e.Fallback, e.FallbackE)
}

// ErrGetSDRRepoInfo indicates the IPMI Get SDR Repository Info command
// failed at the transport layer.
type ErrGetSDRRepoInfo struct {
	Cause error
}

func (e ErrGetSDRRepoInfo) Error() string {
	return fmt.Sprintf("bmc: get SDR repository info: %v", e.Cause)
}

func (e ErrGetSDRRepoInfo) Unwrap() error { return e.Cause }

// ErrSDRResponseTooShort indicates an SDR-related IPMI response did not
// contain enough bytes to interpret. Operation identifies which SDR
// command produced the truncated reply.
type ErrSDRResponseTooShort struct {
	Operation string
	Length    int
	Expected  int
}

func (e ErrSDRResponseTooShort) Error() string {
	op := e.Operation
	if op == "" {
		op = "SDR"
	}
	return fmt.Sprintf("bmc: %s response too short: %d bytes (need >=%d)",
		op, e.Length, e.Expected)
}

// ErrReserveSDR indicates the IPMI Reserve SDR Repository command
// failed at the transport layer.
type ErrReserveSDR struct {
	Cause error
}

func (e ErrReserveSDR) Error() string {
	return fmt.Sprintf("bmc: reserve SDR repository: %v", e.Cause)
}

func (e ErrReserveSDR) Unwrap() error { return e.Cause }

// ErrGetFRUInfo indicates the IPMI Get FRU Inventory Area Info command
// failed at the transport layer.
type ErrGetFRUInfo struct {
	Cause error
}

func (e ErrGetFRUInfo) Error() string {
	return fmt.Sprintf("bmc: get FRU inventory area info: %v", e.Cause)
}

func (e ErrGetFRUInfo) Unwrap() error { return e.Cause }

// ErrReadFRU indicates a Read FRU Data command failed for a chunk at
// the given offset.
type ErrReadFRU struct {
	Offset int
	Cause  error
}

func (e ErrReadFRU) Error() string {
	return fmt.Sprintf("bmc: read FRU data at offset %d: %v", e.Offset, e.Cause)
}

func (e ErrReadFRU) Unwrap() error { return e.Cause }

// ErrBMCResetTimeout indicates the BMC did not become ready within the
// configured deadline after a reset operation. Cause is the last
// connection error observed before the deadline expired.
type ErrBMCResetTimeout struct {
	Cause error
}

func (e ErrBMCResetTimeout) Error() string {
	return fmt.Sprintf("bmc: timed out waiting for BMC to become ready after reset: %v", e.Cause)
}

func (e ErrBMCResetTimeout) Unwrap() error { return e.Cause }

// ErrRedfishServiceRootStatus indicates the Redfish service root
// returned a non-2xx HTTP status code during vendor probing.
type ErrRedfishServiceRootStatus struct {
	Status int
}

func (e ErrRedfishServiceRootStatus) Error() string {
	return fmt.Sprintf("bmc: redfish service root status %d", e.Status)
}

// ErrEventLogRead indicates the BMC's System Event Log could not be read.
// Operation names the step (info, reserve, entry, log service) so a
// truncated or refused read is attributable.
type ErrEventLogRead struct {
	Operation string
	Cause     error
}

func (e ErrEventLogRead) Error() string {
	if e.Cause != nil {
		return fmt.Sprintf("bmc: event log %s failed: %v", e.Operation, e.Cause)
	}
	return fmt.Sprintf("bmc: event log %s failed", e.Operation)
}

func (e ErrEventLogRead) Unwrap() error { return e.Cause }

// ErrEventLogWalkStalled indicates an IPMI Get SEL Entry walk that
// returned the same record id as the next id: the BMC would loop
// forever, and the records read so far are not the whole log.
type ErrEventLogWalkStalled struct {
	RecordID uint16
	Read     int
	Reported int
}

func (e ErrEventLogWalkStalled) Error() string {
	return fmt.Sprintf("bmc: SEL walk stalled at record %d after %d of %d reported entries", e.RecordID, e.Read, e.Reported)
}

// ErrEventLogPaging indicates a Redfish LogEntries walk that could not
// finish: a repeated @odata.nextLink, or the page bound reached with
// another page still advertised.
type ErrEventLogPaging struct {
	Link  string
	Pages int
}

func (e ErrEventLogPaging) Error() string {
	return fmt.Sprintf("bmc: Redfish log paging did not terminate after %d pages (next %s)", e.Pages, e.Link)
}
