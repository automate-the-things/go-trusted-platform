package measure

import (
	"crypto"
	"fmt"
)

// UnsupportedBankError is a PCR bank whose hash is not linked into the binary.
type UnsupportedBankError struct {
	Hash crypto.Hash
}

func (e *UnsupportedBankError) Error() string {
	return fmt.Sprintf("measure: PCR bank %v is not supported", e.Hash)
}

// DigestSizeError is a digest whose length does not match its bank.
type DigestSizeError struct {
	Hash  crypto.Hash
	Index int
	Got   int
}

func (e *DigestSizeError) Error() string {
	return fmt.Sprintf("measure: digest %d is %d bytes, the %v bank needs %d", e.Index, e.Got, e.Hash, e.Hash.Size())
}

// MissingInputError is a build input a PCR's prediction needs and did not get.
type MissingInputError struct {
	PCR   int
	Input string
}

func (e *MissingInputError) Error() string {
	return fmt.Sprintf("measure: PCR %d cannot be predicted without %s", e.PCR, e.Input)
}

// MalformedImageError is a PE/COFF image, or a U-Boot binary, the
// predictors cannot read.
type MalformedImageError struct {
	Reason string
}

func (e *MalformedImageError) Error() string {
	return "measure: malformed image: " + e.Reason
}

// MalformedFirmwareError is a guest firmware file whose table or SEV metadata
// PredictSNPLaunch cannot read. Offset is the place in the file, zero when
// the reason is not about one place.
type MalformedFirmwareError struct {
	Offset int
	Reason string
}

func (e *MalformedFirmwareError) Error() string {
	return fmt.Sprintf("measure: malformed guest firmware at byte %d: %s", e.Offset, e.Reason)
}

// MissingHashPageError is a guest firmware file without a page for the hashes
// of the kernel file, the initrd and the command line.
type MissingHashPageError struct {
	Reason string
}

func (e *MissingHashPageError) Error() string {
	return "measure: the guest firmware has no hash page: " + e.Reason
}

// UnknownCPUModelError is a CPU model whose processor signature the
// prediction does not know.
type UnknownCPUModelError struct {
	Model string
}

func (e *UnknownCPUModelError) Error() string {
	return fmt.Sprintf("measure: no processor signature is known for CPU model %q", e.Model)
}

// ProcessorCountError is a number of virtual processors no guest can have.
type ProcessorCountError struct {
	Count int
}

func (e *ProcessorCountError) Error() string {
	return fmt.Sprintf("measure: a guest cannot have %d processors", e.Count)
}

// MalformedEventLogError is a TCG event log ParseEventLog cannot read. Offset
// is the first byte of the failing record.
type MalformedEventLogError struct {
	Offset int
	Reason string
}

func (e *MalformedEventLogError) Error() string {
	return fmt.Sprintf("measure: malformed event log at byte %d: %s", e.Offset, e.Reason)
}

// MissingBankError is a PCR bank the event log does not carry.
type MissingBankError struct {
	Hash crypto.Hash
}

func (e *MissingBankError) Error() string {
	return fmt.Sprintf("measure: the event log has no %v bank", e.Hash)
}

// PCRMismatchError is a PCR whose event-log replay differs from the
// manifest's prediction. Replayed is nil when the log does not extend the
// PCR at all.
type PCRMismatchError struct {
	Hash      crypto.Hash
	PCR       int
	Predicted []byte
	Replayed  []byte
}

func (e *PCRMismatchError) Error() string {
	return fmt.Sprintf("measure: %v PCR %d: the event log replays to %x, the manifest predicts %x", e.Hash, e.PCR, e.Replayed, e.Predicted)
}
