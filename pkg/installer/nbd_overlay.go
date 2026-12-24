//go:build nbd

package installer

import (
	"context"

	"github.com/jeremyhahn/go-trusted-platform/pkg/initrd"
)

// attachNBDOverlay is initrd.AttachNBDOverlay. It is a variable only so the
// FIPS build's tests (where the real attach refuses before any step) can run
// the installer's attach tests with their fake steps.
var attachNBDOverlay = initrd.AttachNBDOverlay

// WithNBDOverlaySteps supplies the diskless-nbd attach the live environment
// runs before the install takes the export (docs/plans/1695.md slice 5): the
// same initrd.AttachNBDOverlay the initrd runs at boot, in the same order
// (provisioning network, enroll-01, device configuration, overlay, NBD).
// The enroll step is always the installer's enrollment client
// (WithIdentityEnroller), so the node enrols once, through one client; a
// device configuration source that needs the IDevID
// (*initrd.DeliveredDeviceConfig with no Identity) reads it from that step.
func WithNBDOverlaySteps(steps initrd.NBDOverlaySteps) InstallerOption {
	return func(i *installer) { i.nbdOverlay = &steps }
}

// attachNBDExport makes a diskless-nbd node's export ready to install onto.
// With no overlay steps it only enrols, and useNBDTarget then requires the
// export already attached. With them it runs the whole attach: the node
// enrols inside it, and nothing touches the TPM or a disk unless every step,
// the NBD attach last, succeeded on /dev/nbd0.
func (i *installer) attachNBDExport(ctx context.Context) error {
	if i.nbdOverlay == nil {
		return i.enrollNBDIdentity(ctx)
	}
	if i.enroller == nil {
		return ErrEnrollment("refusing to attach the NBD export", &EnrollmentError{
			Reason: "no enrollment client is configured",
		})
	}
	enroll := &initrd.ACMEIdentityEnroll{Client: i.enroller}
	steps := *i.nbdOverlay
	steps.Enroll = enroll
	if delivered, ok := steps.Config.(*initrd.DeliveredDeviceConfig); ok && delivered.Identity == nil {
		withIdentity := *delivered
		withIdentity.Identity = enroll
		steps.Config = &withIdentity
	}
	device, err := attachNBDOverlay(ctx, steps)
	if err != nil {
		return ErrNBDTarget("refusing to install", err)
	}
	if device != nbdTargetDevice {
		return ErrNBDTarget("refusing to install", &NBDTargetError{
			Device: device,
			Reason: "the overlay attach put the export on " + device + ", not " + nbdTargetDevice,
		})
	}
	i.logger.Info("[INSTALLER] diskless-nbd export attached over the overlay",
		"device", device, "idevid_subject", enroll.IDevID.Subject.CommonName)
	return nil
}
